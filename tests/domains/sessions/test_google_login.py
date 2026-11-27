from collections.abc import Generator

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core.security import decode_token, get_password_hash
from app.domains.federated_identities.models import FederatedIdentity
from app.domains.mfa.models import UserMfa
from app.domains.sessions.models import UserSession
from app.domains.users.models import User
from app.integrations.google import (
    GoogleProfile,
    GoogleUnavailableError,
    InvalidGoogleTokenError,
    get_google_verifier,
)
from app.main import app

SETUP = "/users/me/mfa/setup"
ENABLE = "/users/me/mfa/enable"
GOOGLE = "/sessions/google"
LOGIN = "/sessions"
DISABLE = "/users/me/mfa/disable"


def create_user_helper(
    session: Session, email: str = "ana@example.com", password: str = "Passw0rdOk"
) -> User:
    user = User(email=email, name="Ana", hashed_password=get_password_hash(password))
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def headers(user: User) -> dict[str, str]:
    return {"X-User-Id": str(user.id)}


def activate(client: TestClient, user: User) -> str:
    """Turn 2FA on through the API. Returns the secret."""
    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]
    response = client.post(
        ENABLE, headers=headers(user), json={"code": pyotp.TOTP(secret).now()}
    )
    assert response.status_code == 200
    return secret


class FakeGoogleVerifier:
    """Answers with the profile (or the error) the test sets; never touches the network."""

    def __init__(self) -> None:
        self.result: GoogleProfile | Exception = GoogleProfile(
            subject="google-sub-1",
            email="ana@example.com",
            email_verified=True,
            name="Ana Pérez",
        )
        self.seen: list[str] = []

    def verify(self, token: str) -> GoogleProfile:
        self.seen.append(token)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture(name="google")
def google_fixture(client: TestClient) -> Generator[FakeGoogleVerifier, None, None]:
    fake = FakeGoogleVerifier()
    app.dependency_overrides[get_google_verifier] = lambda: fake
    yield fake
    app.dependency_overrides.pop(get_google_verifier, None)


def login_google(client: TestClient, token: str = "id-token"):
    return client.post(GOOGLE, json={"idToken": token})


def users_with_email(session: Session, email: str) -> list[User]:
    session.expire_all()
    return list(session.exec(select(User).where(User.email == email)).all())


def identities(session: Session) -> list[FederatedIdentity]:
    session.expire_all()
    return list(session.exec(select(FederatedIdentity)).all())


# --- CA1: a new account ------------------------------------------------------


def test_a_new_google_user_gets_an_account_and_a_session(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    response = login_google(client, "the-token")

    assert response.status_code == 200
    data = response.json()["data"]
    assert data["user"]["email"] == "ana@example.com"
    assert data["user"]["name"] == "Ana Pérez"
    assert decode_token(data["accessToken"]) is not None
    assert google.seen == ["the-token"]
    (user,) = users_with_email(session, "ana@example.com")
    assert user.hashed_password is None
    (identity,) = identities(session)
    assert (identity.provider, identity.subject) == ("google", "google-sub-1")
    assert identity.user_id == user.id
    assert (
        len(
            session.exec(
                select(UserSession).where(UserSession.user_id == user.id)
            ).all()
        )
        == 1
    )


def test_the_account_name_falls_back_to_the_email_and_fits_the_limit(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    google.result = GoogleProfile("sub-2", "sin.nombre@example.com", True, None)

    assert login_google(client).json()["data"]["user"]["name"] == "sin.nombre"

    google.result = GoogleProfile("sub-3", "largo@example.com", True, "N" * 200)
    assert len(login_google(client).json()["data"]["user"]["name"]) == 80

    # A blank name must not leave the full email as the public name.
    google.result = GoogleProfile("sub-4", "en.blanco@example.com", True, "   ")
    assert login_google(client).json()["data"]["user"]["name"] == "en.blanco"


def test_the_second_google_login_reuses_the_account(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    first = login_google(client).json()["data"]["user"]["id"]
    second = login_google(client).json()["data"]["user"]["id"]

    assert first == second
    assert len(users_with_email(session, "ana@example.com")) == 1
    assert len(identities(session)) == 1


def test_a_google_account_follows_its_sub_when_the_email_changes(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    first = login_google(client).json()["data"]["user"]["id"]
    google.result = GoogleProfile("google-sub-1", "ana.nueva@example.com", True, "Ana")

    second = login_google(client).json()["data"]["user"]

    assert second["id"] == first
    assert second["email"] == "ana@example.com"
    assert users_with_email(session, "ana.nueva@example.com") == []


# --- CA2: an existing account ------------------------------------------------


def test_a_verified_email_links_the_existing_account(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    existing = create_user_helper(
        session, email="ana@example.com", password="Passw0rdOk"
    )

    response = login_google(client)

    assert response.status_code == 200
    assert response.json()["data"]["user"]["id"] == str(existing.id)
    (identity,) = identities(session)
    assert identity.user_id == existing.id
    assert len(users_with_email(session, "ana@example.com")) == 1
    # It keeps its password.
    assert (
        client.post(
            LOGIN, json={"email": "ana@example.com", "password": "Passw0rdOk"}
        ).status_code
        == 200
    )


def test_the_email_is_matched_ignoring_case(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    existing = create_user_helper(session, email="ana@example.com")
    google.result = GoogleProfile("sub-9", "Ana@Example.com", True, "Ana")

    assert login_google(client).json()["data"]["user"]["id"] == str(existing.id)


def test_an_unverified_email_neither_links_nor_creates(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    create_user_helper(session, email="ana@example.com")
    google.result = GoogleProfile("sub-evil", "ana@example.com", False, "Ana")

    response = login_google(client)

    assert response.status_code == 401
    assert identities(session) == []
    google.result = GoogleProfile("sub-evil", "otra@example.com", False, "Otra")
    assert login_google(client).status_code == 401
    assert users_with_email(session, "otra@example.com") == []


# --- CA3: Google is unavailable ------------------------------------------------


def test_google_being_down_is_a_503_with_the_password_alternative(
    client: TestClient, google: FakeGoogleVerifier
):
    google.result = GoogleUnavailableError("timeout")

    response = login_google(client)

    assert response.status_code == 503
    assert response.headers["content-type"].startswith("application/problem+json")
    assert "correo y contraseña" in response.json()["detail"]


def test_an_invalid_token_is_a_401(client: TestClient, google: FakeGoogleVerifier):
    google.result = InvalidGoogleTokenError("Token expired")

    response = login_google(client)

    assert response.status_code == 401
    assert "Token expired" not in response.text


def test_a_missing_id_token_is_a_422(client: TestClient, google: FakeGoogleVerifier):
    assert client.post(GOOGLE, json={}).status_code == 422
    assert client.post(GOOGLE, json={"idToken": ""}).status_code == 422


# --- suspension and 2FA --------------------------------------------------------


def test_a_suspended_account_cannot_sign_in_with_google(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    from datetime import datetime, timezone

    user = create_user_helper(session, email="ana@example.com")
    user.suspended_at = datetime.now(timezone.utc)
    session.add(user)
    session.commit()

    response = login_google(client)

    assert response.status_code == 403
    session.expire_all()
    assert (
        session.exec(select(UserSession).where(UserSession.user_id == user.id)).all()
        == []
    )


def test_an_account_with_2fa_gets_a_challenge_instead_of_a_session(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    user = create_user_helper(session, email="ana@example.com", password="Passw0rdOk")
    activate(client, user)

    response = login_google(client)

    assert response.status_code == 200
    data = response.json()["data"]
    assert data["mfaRequired"] is True
    assert "accessToken" not in data
    session.expire_all()
    assert (
        session.exec(select(UserSession).where(UserSession.user_id == user.id)).all()
        == []
    )
    assert session.exec(select(UserMfa)).first() is not None


# --- no password ----------------------------------------------------------------


def test_a_google_only_account_cannot_sign_in_with_a_password(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    login_google(client)

    for password in ("", "Passw0rdOk", "None"):
        response = client.post(
            LOGIN, json={"email": "ana@example.com", "password": password}
        )
        assert response.status_code == 401
        assert (
            response.json()["detail"]
            == "El correo electrónico o la contraseña son incorrectos"
        )


def test_a_google_only_account_cannot_disable_2fa_with_a_password(
    client: TestClient, session: Session, google: FakeGoogleVerifier
):
    user_id = login_google(client).json()["data"]["user"]["id"]
    user = session.get(User, user_id)
    assert user is not None
    activate(client, user)

    response = client.post(
        DISABLE, headers=headers(user), json={"password": "Passw0rdOk"}
    )

    assert response.status_code == 409


def test_a_user_with_a_password_is_unaffected_by_the_nullable_column(
    client: TestClient, session: Session
):
    user = User(
        email="pw@example.com",
        name="Pw",
        hashed_password=get_password_hash("Passw0rdOk"),
    )
    session.add(user)
    session.commit()

    assert (
        client.post(
            LOGIN, json={"email": "pw@example.com", "password": "Passw0rdOk"}
        ).status_code
        == 200
    )
