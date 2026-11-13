from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core.config import get_settings
from app.core.security import hash_token, verify_password
from app.domains.password_resets.models import PasswordResetToken
from app.domains.sessions.models import UserSession
from app.domains.users.models import User
from app.integrations.redis import get_token_revocation_store
from app.main import app

from .conftest import FakeEmailSender
from .test_router import create_user, request_reset, token_from

NEW_PASSWORD = "BrandNewPass456"
INVALID_LINK_DETAIL = "El enlace no es válido o ya venció."


class RecordingRevocationStore:
    def __init__(self) -> None:
        self.revoked: list[tuple[str, int]] = []

    def revoke_token(self, jti: str, ttl_seconds: int) -> None:
        self.revoked.append((jti, ttl_seconds))


@pytest.fixture
def revocations(client: TestClient) -> RecordingRevocationStore:
    recorder = RecordingRevocationStore()
    app.dependency_overrides[get_token_revocation_store] = lambda: recorder
    return recorder


def issue_token(client: TestClient, sender: FakeEmailSender, email: str) -> str:
    """Ask for a link the way a user does and return the token it carries."""
    request_reset(client, email)
    return token_from(sender.sent[-1][1])


def check(client: TestClient, token: str):
    return client.post("/password-resets/check", json={"token": token})


def confirm(client: TestClient, token: str, new_password: str = NEW_PASSWORD):
    return client.post(
        "/password-resets/confirm", json={"token": token, "newPassword": new_password}
    )


def login(client: TestClient, email: str, password: str):
    return client.post("/sessions", json={"email": email, "password": password})


def expire(session: Session, token: str) -> None:
    row = session.exec(
        select(PasswordResetToken).where(
            PasswordResetToken.token_hash == hash_token(token)
        )
    ).one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    session.add(row)
    session.commit()


def assert_invalid_link(response) -> None:
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["detail"] == INVALID_LINK_DETAIL


# --- check (CA2) ---


def test_check_accepts_a_valid_token_and_does_not_spend_it(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)
    token = issue_token(client, sender, "ana@example.com")

    assert check(client, token).status_code == 204
    assert check(client, token).status_code == 204


def test_check_rejects_an_unknown_token(client: TestClient) -> None:
    assert_invalid_link(check(client, "does-not-exist"))


def test_check_rejects_an_expired_token(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)
    token = issue_token(client, sender, "ana@example.com")
    expire(session, token)

    assert_invalid_link(check(client, token))


def test_check_rejects_a_used_token(
    client: TestClient,
    session: Session,
    sender: FakeEmailSender,
    revocations: RecordingRevocationStore,
) -> None:
    create_user(session)
    token = issue_token(client, sender, "ana@example.com")
    assert confirm(client, token).status_code == 204

    assert_invalid_link(check(client, token))


def test_check_rejects_a_token_replaced_by_a_newer_request(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)
    old = issue_token(client, sender, "ana@example.com")
    new = issue_token(client, sender, "ana@example.com")

    assert_invalid_link(check(client, old))
    assert check(client, new).status_code == 204


def test_check_requires_a_token(client: TestClient) -> None:
    response = client.post("/password-resets/check", json={})

    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")


# --- confirm (CA3) ---


def test_confirm_sets_the_new_password_and_the_old_one_stops_working(
    client: TestClient,
    session: Session,
    sender: FakeEmailSender,
    revocations: RecordingRevocationStore,
) -> None:
    user = create_user(session)
    token = issue_token(client, sender, "ana@example.com")

    response = confirm(client, token)

    assert response.status_code == 204
    assert response.content == b""
    assert login(client, "ana@example.com", NEW_PASSWORD).status_code == 200
    assert login(client, "ana@example.com", "ValidPassword123").status_code == 401
    session.expire_all()
    stored = session.get(User, user.id)
    assert stored is not None
    assert stored.hashed_password != NEW_PASSWORD
    assert verify_password(NEW_PASSWORD, stored.hashed_password)


def test_confirm_revokes_every_session_and_denylists_its_access_token(
    client: TestClient,
    session: Session,
    sender: FakeEmailSender,
    revocations: RecordingRevocationStore,
) -> None:
    create_user(session)
    for _ in range(2):
        assert login(client, "ana@example.com", "ValidPassword123").status_code == 200
    live_jtis = {s.access_token_jti for s in session.exec(select(UserSession)).all()}
    assert len(live_jtis) == 2
    token = issue_token(client, sender, "ana@example.com")

    assert confirm(client, token).status_code == 204

    session.expire_all()
    sessions = session.exec(select(UserSession)).all()
    assert all(s.is_revoked and s.revoked_at is not None for s in sessions)
    ttl = get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert {jti for jti, _ in revocations.revoked} == live_jtis
    assert {t for _, t in revocations.revoked} == {ttl}


def test_confirm_leaves_the_sessions_of_other_accounts_alone(
    client: TestClient,
    session: Session,
    sender: FakeEmailSender,
    revocations: RecordingRevocationStore,
) -> None:
    create_user(session)
    other = create_user(session, email="bruno@example.com")
    assert login(client, "bruno@example.com", "ValidPassword123").status_code == 200
    token = issue_token(client, sender, "ana@example.com")

    assert confirm(client, token).status_code == 204

    session.expire_all()
    other_session = session.exec(
        select(UserSession).where(UserSession.user_id == other.id)
    ).one()
    assert other_session.is_revoked is False
    assert revocations.revoked == []


def test_a_second_use_of_the_same_link_fails(
    client: TestClient,
    session: Session,
    sender: FakeEmailSender,
    revocations: RecordingRevocationStore,
) -> None:
    create_user(session)
    token = issue_token(client, sender, "ana@example.com")
    assert confirm(client, token).status_code == 204

    assert_invalid_link(confirm(client, token, "AnotherPass789"))

    assert login(client, "ana@example.com", NEW_PASSWORD).status_code == 200
    assert login(client, "ana@example.com", "AnotherPass789").status_code == 401


def test_confirm_rejects_an_unknown_token(
    client: TestClient, revocations: RecordingRevocationStore
) -> None:
    assert_invalid_link(confirm(client, "does-not-exist"))
    assert revocations.revoked == []


def test_confirm_rejects_an_expired_token_and_keeps_the_password(
    client: TestClient,
    session: Session,
    sender: FakeEmailSender,
    revocations: RecordingRevocationStore,
) -> None:
    create_user(session)
    token = issue_token(client, sender, "ana@example.com")
    expire(session, token)

    assert_invalid_link(confirm(client, token))

    assert login(client, "ana@example.com", "ValidPassword123").status_code == 200


@pytest.mark.parametrize(
    "password",
    ["short1A", "alllowercase123", "ALLUPPERCASE123", "NoDigitsHereAtAll"],
)
def test_a_weak_password_gets_a_readable_422_and_the_token_survives(
    client: TestClient,
    session: Session,
    sender: FakeEmailSender,
    revocations: RecordingRevocationStore,
    password: str,
) -> None:
    create_user(session)
    token = issue_token(client, sender, "ana@example.com")

    response = confirm(client, token, password)

    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["title"] == "Error de validación"
    detail = response.json()["detail"].lower()
    assert "contraseña" in detail or "caracteres" in detail
    assert check(client, token).status_code == 204
    assert login(client, "ana@example.com", "ValidPassword123").status_code == 200


def test_confirm_spends_every_other_link_of_the_account(
    client: TestClient,
    session: Session,
    sender: FakeEmailSender,
    revocations: RecordingRevocationStore,
) -> None:
    user = create_user(session)
    token = issue_token(client, sender, "ana@example.com")
    # A second, still-unused link that predates the confirm (e.g. inserted by a race).
    stray = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_token("stray"),
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    session.add(stray)
    session.commit()

    assert confirm(client, token).status_code == 204

    assert_invalid_link(check(client, "stray"))
