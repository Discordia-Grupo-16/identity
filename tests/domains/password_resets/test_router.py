from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core.security import get_password_hash, hash_token
from app.domains.password_resets.models import PasswordResetToken
from app.domains.password_resets.services import ACCEPTED_MESSAGE
from app.domains.users.models import User
from app.integrations.email import get_email_sender
from app.main import app


class FakeEmailSender:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []
        self.fail = False

    def send_password_reset(self, to: str, link: str) -> None:
        if self.fail:
            raise RuntimeError("provider down")
        self.sent.append((to, link))


@pytest.fixture
def sender(client: TestClient) -> FakeEmailSender:
    fake = FakeEmailSender()
    app.dependency_overrides[get_email_sender] = lambda: fake
    return fake


def create_user(session: Session, email: str = "ana@example.com", **extra) -> User:
    user = User(
        email=email,
        name="Ana",
        hashed_password=get_password_hash("ValidPassword123"),
        **extra,
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def request_reset(client: TestClient, email: str):
    return client.post("/password-resets", json={"email": email})


def token_from(link: str) -> str:
    base, _, fragment = link.partition("#token=")
    assert base and fragment
    return fragment


def test_existing_account_gets_the_link_and_only_its_hash_is_stored(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    user = create_user(session)

    response = request_reset(client, "ana@example.com")

    assert response.status_code == 202
    assert response.json() == {"data": {"message": ACCEPTED_MESSAGE}}
    assert len(sender.sent) == 1
    to, link = sender.sent[0]
    assert to == "ana@example.com"
    token = token_from(link)

    rows = session.exec(select(PasswordResetToken)).all()
    assert len(rows) == 1
    assert rows[0].user_id == user.id
    assert rows[0].token_hash == hash_token(token)
    assert rows[0].token_hash != token
    assert rows[0].used_at is None
    assert rows[0].expires_at - rows[0].created_at <= timedelta(hours=1)
    assert rows[0].expires_at > datetime.now(timezone.utc)


def test_email_is_normalized(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)

    response = request_reset(client, "  ANA@Example.com ")

    assert response.status_code == 202
    assert [to for to, _ in sender.sent] == ["ana@example.com"]


def test_unknown_account_gets_the_same_answer_and_no_email(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    known = create_user(session)
    known_response = request_reset(client, known.email)
    sender.sent.clear()

    unknown_response = request_reset(client, "nobody@example.com")

    assert unknown_response.status_code == known_response.status_code == 202
    assert unknown_response.json() == known_response.json()
    assert sender.sent == []
    assert len(session.exec(select(PasswordResetToken)).all()) == 1


def test_suspended_account_gets_the_same_answer_and_no_email(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session, suspended_at=datetime.now(timezone.utc))

    response = request_reset(client, "ana@example.com")

    assert response.status_code == 202
    assert response.json() == {"data": {"message": ACCEPTED_MESSAGE}}
    assert sender.sent == []
    assert session.exec(select(PasswordResetToken)).all() == []


def test_a_new_request_invalidates_the_previous_tokens(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)

    request_reset(client, "ana@example.com")
    request_reset(client, "ana@example.com")

    first_hash = hash_token(token_from(sender.sent[0][1]))
    second_hash = hash_token(token_from(sender.sent[1][1]))
    assert first_hash != second_hash
    session.expire_all()
    rows = {r.token_hash: r for r in session.exec(select(PasswordResetToken)).all()}
    assert rows[first_hash].used_at is not None
    assert rows[second_hash].used_at is None


def test_a_failing_email_provider_does_not_change_the_answer(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)
    sender.fail = True

    response = request_reset(client, "ana@example.com")

    assert response.status_code == 202
    assert response.json() == {"data": {"message": ACCEPTED_MESSAGE}}


@pytest.mark.parametrize("email", ["not-an-email", "", "a@"])
def test_invalid_email_is_rejected(
    client: TestClient, sender: FakeEmailSender, email: str
) -> None:
    response = request_reset(client, email)

    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")
    assert sender.sent == []
