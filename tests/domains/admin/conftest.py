import pytest
from fastapi.testclient import TestClient

from app.integrations.events import get_event_publisher
from app.integrations.redis import get_token_revocation_store
from app.main import app


class RecordingEventPublisher:
    def __init__(self, call_log: list[str]) -> None:
        self.events: list[tuple[str, dict, str | None]] = []
        self._call_log = call_log

    def publish(
        self, event_type: str, data: dict, correlation_id: str | None
    ) -> None:
        self._call_log.append("publish")
        self.events.append((event_type, data, correlation_id))


class RecordingRevocationStore:
    def __init__(self, call_log: list[str]) -> None:
        self.revoked: list[tuple[str, int]] = []
        self._call_log = call_log

    def revoke_token(self, jti: str, ttl_seconds: int) -> None:
        self._call_log.append("revoke")
        self.revoked.append((jti, ttl_seconds))


@pytest.fixture
def call_log() -> list[str]:
    """Order in which the recorders were called ('revoke' / 'publish')."""
    return []


# `client` clears dependency_overrides on teardown, so these need no cleanup.
@pytest.fixture
def publisher(client: TestClient, call_log: list[str]) -> RecordingEventPublisher:
    recorder = RecordingEventPublisher(call_log)
    app.dependency_overrides[get_event_publisher] = lambda: recorder
    return recorder


@pytest.fixture
def revocations(client: TestClient, call_log: list[str]) -> RecordingRevocationStore:
    recorder = RecordingRevocationStore(call_log)
    app.dependency_overrides[get_token_revocation_store] = lambda: recorder
    return recorder
