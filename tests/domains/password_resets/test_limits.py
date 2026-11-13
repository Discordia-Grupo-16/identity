from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.domains.password_resets.models import PasswordResetToken
from app.domains.password_resets.services import ACCEPTED_MESSAGE
from app.integrations.redis import AttemptLimiter

from .conftest import FakeEmailSender
from .test_router import create_user, request_reset

RIGHT_PASSWORD = "ValidPassword123"


def login(client: TestClient, email: str, password: str = "WrongPassword123"):
    return client.post("/sessions", json={"email": email, "password": password})


def key_of(email: str, action: str) -> str:
    return AttemptLimiter._key(action, email)


# --- emails per account (CA5) ---


def test_the_fourth_request_in_an_hour_sends_nothing_and_answers_the_same(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)

    responses = [request_reset(client, "ana@example.com") for _ in range(4)]

    assert [r.status_code for r in responses] == [202, 202, 202, 202]
    assert all(r.json() == {"data": {"message": ACCEPTED_MESSAGE}} for r in responses)
    assert len(sender.sent) == 3
    # The silent request issued no token either, so it invalidated nothing.
    assert len(session.exec(select(PasswordResetToken)).all()) == 3


def test_the_limit_is_per_account(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)
    create_user(session, email="bruno@example.com")
    for _ in range(4):
        request_reset(client, "ana@example.com")
    sender.sent.clear()

    request_reset(client, "bruno@example.com")

    assert [to for to, _ in sender.sent] == ["bruno@example.com"]


def test_the_email_is_normalized_before_counting(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)

    for email in (
        "ana@example.com",
        " ANA@example.com",
        "Ana@Example.com",
        "ana@example.com ",
    ):
        request_reset(client, email)

    assert len(sender.sent) == 3


def test_unknown_emails_are_counted_too_so_the_limit_reveals_nothing(
    client: TestClient, sender: FakeEmailSender, fake_redis
) -> None:
    for _ in range(5):
        response = request_reset(client, "nobody@example.com")
        assert response.status_code == 202

    assert int(fake_redis.values[key_of("nobody@example.com", "password-reset")]) == 5
    assert sender.sent == []


def test_the_window_is_one_hour(
    client: TestClient, session: Session, sender: FakeEmailSender, fake_redis
) -> None:
    create_user(session)

    request_reset(client, "ana@example.com")

    assert fake_redis.ttls[key_of("ana@example.com", "password-reset")] == 3600


# --- failed logins per account ---


def test_the_eleventh_failed_login_is_a_429_even_with_the_right_password(
    client: TestClient, session: Session
) -> None:
    create_user(session)

    statuses = [login(client, "ana@example.com").status_code for _ in range(10)]
    blocked = login(client, "ana@example.com", RIGHT_PASSWORD)

    assert statuses == [401] * 10
    assert blocked.status_code == 429
    assert blocked.headers["content-type"].startswith("application/problem+json")
    assert blocked.json()["title"] == "Demasiados intentos"
    assert (
        blocked.json()["detail"]
        == "Demasiados intentos. Probá de nuevo en unos minutos."
    )


def test_an_unregistered_email_is_limited_the_same_way(client: TestClient) -> None:
    statuses = [login(client, "nobody@example.com").status_code for _ in range(11)]

    assert statuses == [401] * 10 + [429]


def test_the_login_window_is_fifteen_minutes(
    client: TestClient, session: Session, fake_redis
) -> None:
    create_user(session)

    login(client, "ana@example.com")

    assert fake_redis.ttls[key_of("ana@example.com", "login")] == 15 * 60


def test_a_good_login_clears_the_counter(
    client: TestClient, session: Session, fake_redis
) -> None:
    create_user(session)
    for _ in range(9):
        login(client, "ana@example.com")

    assert login(client, "ana@example.com", RIGHT_PASSWORD).status_code == 200

    assert key_of("ana@example.com", "login") not in fake_redis.values
    # Nine more failures are allowed again.
    assert [login(client, "ana@example.com").status_code for _ in range(9)] == [401] * 9


def test_the_login_limit_is_per_email_and_case_insensitive(
    client: TestClient, session: Session
) -> None:
    create_user(session)
    create_user(session, email="bruno@example.com")
    for _ in range(10):
        login(client, "ANA@example.com")

    assert login(client, "ana@example.com", RIGHT_PASSWORD).status_code == 429
    assert login(client, "bruno@example.com", RIGHT_PASSWORD).status_code == 200


def test_the_login_and_reset_counters_are_independent(
    client: TestClient, session: Session, sender: FakeEmailSender
) -> None:
    create_user(session)
    for _ in range(10):
        login(client, "ana@example.com")

    request_reset(client, "ana@example.com")

    assert len(sender.sent) == 1
