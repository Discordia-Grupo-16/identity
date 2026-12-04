import os
from collections.abc import Generator
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, SQLModel, create_engine, text

# Tests never talk to RabbitMQ: the publisher is replaced per test (see tests/domains/admin/conftest.py).
# Must run before any `app` import: Settings is cached the first time it is read.
os.environ["EVENT_BUS_ENABLED"] = "false"
# A throwaway Fernet key, so the TOTP secrets can be encrypted in tests.
os.environ["MFA_ENCRYPTION_KEY"] = "dGVzdC1rZXktZm9yLXRlc3RzLW9ubHktMDEyMzQ1Njc="

from app.core.config import get_settings
from app.core.database import get_session
from app.domains.federated_identities.models import *
from app.domains.incidents.models import *
from app.domains.mfa.models import *
from app.domains.monitoring.models import *
from app.domains.password_resets.models import *
from app.domains.sessions.models import *
from app.domains.users.models import *
from app.integrations.redis import (
    AttemptLimiter,
    MfaChallengeStore,
    get_attempt_limiter,
    get_mfa_challenge_store,
)
from app.main import app

settings = get_settings()

TEST_DB_NAME = f"{settings.DATABASE_NAME}_test"
TEST_DB_URL = (
    f"postgresql+psycopg://{settings.DATABASE_USER}:{settings.DATABASE_PASSWORD}@"
    f"{settings.DATABASE_HOST}:{settings.DATABASE_PORT}/{TEST_DB_NAME}"
)


def ensure_test_db_exists() -> None:
    """Dynamically create test database if it does not exist."""
    admin_url = urlsplit(settings.database_url)._replace(path="/postgres").geturl()

    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        exists = conn.execute(
            text(f"SELECT 1 FROM pg_database WHERE datname = '{TEST_DB_NAME}'")
        ).scalar()
        if not exists:
            conn.execute(text(f'CREATE DATABASE "{TEST_DB_NAME}"'))
    admin_engine.dispose()


# Engine targeting exclusively the PostgreSQL test database
test_engine = create_engine(TEST_DB_URL, pool_pre_ping=True)


@pytest.fixture(scope="session", autouse=True)
def setup_test_db() -> Generator[None, None, None]:
    """Create test database and table schema for the test session."""
    ensure_test_db_exists()
    SQLModel.metadata.drop_all(test_engine)
    SQLModel.metadata.create_all(test_engine)
    yield
    SQLModel.metadata.drop_all(test_engine)
    test_engine.dispose()


@pytest.fixture(autouse=True)
def clean_db() -> Generator[None, None, None]:
    """Ensure total test isolation by truncating all tables after each test."""
    yield
    if SQLModel.metadata.tables:
        table_names = ", ".join(f'"{t.name}"' for t in SQLModel.metadata.sorted_tables)
        with test_engine.connect() as conn:
            conn.execute(text(f"TRUNCATE TABLE {table_names} RESTART IDENTITY CASCADE"))
            conn.commit()


@pytest.fixture(name="session")
def session_fixture() -> Generator[Session, None, None]:
    """Provide an independent database session for preparing data or assertions in tests."""
    with Session(test_engine) as session:
        yield session


class FakeCounterRedis:
    """In-memory stand-in for the Redis calls the limiter and the MFA store make (CI has no Redis)."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.ttls: dict[str, int] = {}

    def incr(self, key: str) -> int:
        self.values[key] = str(int(self.values.get(key, 0)) + 1)
        return int(self.values[key])

    def expire(self, key: str, seconds: int) -> bool:
        self.ttls[key] = seconds
        return True

    def set(self, key: str, value: object, ex: int | None = None) -> bool:
        self.values[key] = str(value)
        if ex is not None:
            self.ttls[key] = ex
        return True

    def get(self, key: str) -> str | None:
        return self.values.get(key)

    def delete(self, *keys: str) -> int:
        removed = 0
        for key in keys:
            self.ttls.pop(key, None)
            if self.values.pop(key, None) is not None:
                removed += 1
        return removed


@pytest.fixture(name="fake_redis")
def fake_redis_fixture() -> FakeCounterRedis:
    return FakeCounterRedis()


@pytest.fixture(name="client")
def client_fixture(
    fake_redis: FakeCounterRedis,
) -> Generator[TestClient, None, None]:
    """Provide a decoupled TestClient where each HTTP request manages its own session lifecycle.

    The attempt limiter runs on `fake_redis`, so no test talks to a real Redis.
    """

    def get_session_override() -> Generator[Session, None, None]:
        with Session(test_engine) as session:
            yield session

    app.dependency_overrides[get_session] = get_session_override
    app.dependency_overrides[get_attempt_limiter] = lambda: AttemptLimiter(fake_redis)
    app.dependency_overrides[get_mfa_challenge_store] = lambda: MfaChallengeStore(
        fake_redis
    )
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
