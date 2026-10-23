from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.core.security import decode_token, get_password_hash
from app.domains.users.models import User
from app.domains.users.repositories import UserRepository
from app.integrations.redis import get_token_revocation_store
from app.main import app


@pytest.fixture
def mock_revocation_store():
    mock_store = MagicMock()
    app.dependency_overrides[get_token_revocation_store] = lambda: mock_store
    try:
        yield mock_store
    finally:
        app.dependency_overrides.pop(get_token_revocation_store, None)


def create_user_helper(
    session: Session,
    email: str = "login.test@example.com",
    password: str = "ValidPassword123",
) -> User:
    user_repo = UserRepository(session)
    user = User(
        email=email,
        name="Login Test User",
        hashed_password=get_password_hash(password),
        role="user",
    )
    return user_repo.create(user)


def test_login_success_ca1(client: TestClient, session: Session) -> None:
    """CA 1: Dado que un usuario ingresa email y password correctos, autentica y retorna 200 con sesion activa."""
    create_user_helper(
        session, email="success@example.com", password="SecurePassword123"
    )

    response = client.post(
        "/sessions",
        json={"email": "success@example.com", "password": "SecurePassword123"},
    )

    assert response.status_code == 200
    body = response.json()
    assert "data" in body
    data = body["data"]

    assert data["user"]["email"] == "success@example.com"
    assert data["user"]["name"] == "Login Test User"
    assert data["user"]["role"] == "user"
    assert isinstance(data["accessToken"], str)
    assert isinstance(data["refreshToken"], str)
    assert data["expiresIn"] > 0


def test_login_wrong_password_ca2(client: TestClient, session: Session) -> None:
    """CA 2: Contrasena incorrecta muestra error generico sin revelar que campo es incorrecto."""
    create_user_helper(session, email="user@example.com", password="CorrectPassword123")

    response = client.post(
        "/sessions",
        json={"email": "user@example.com", "password": "WrongPassword999"},
    )

    assert response.status_code == 401
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["type"] == "about:blank"
    assert body["title"] == "Credenciales inválidas"
    assert body["status"] == 401
    assert body["detail"] == "El correo electrónico o la contraseña son incorrectos"
    assert body["instance"] == "/sessions"


def test_login_suspended_user_returns_problem_json_403(
    client: TestClient, session: Session
) -> None:
    """SCRUM-81 CA1: correct credentials but suspended account -> 403."""
    user = create_user_helper(
        session, email="suspended@example.com", password="SecurePassword123"
    )
    user.suspended_at = datetime.now(timezone.utc)
    session.add(user)
    session.commit()

    response = client.post(
        "/sessions",
        json={"email": "suspended@example.com", "password": "SecurePassword123"},
    )

    assert response.status_code == 403
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "Cuenta suspendida"
    assert body["status"] == 403
    assert body["instance"] == "/sessions"


def test_login_unregistered_email_ca3(client: TestClient, session: Session) -> None:
    """CA 3: Email no registrado muestra el mismo error generico que contrasena incorrecta (sin enumeracion)."""
    create_user_helper(
        session, email="registered@example.com", password="CorrectPassword123"
    )

    # Wrong password error for reference
    ref_response = client.post(
        "/sessions",
        json={"email": "registered@example.com", "password": "WrongPassword999"},
    )

    # Unregistered email
    response = client.post(
        "/sessions",
        json={"email": "unregistered@example.com", "password": "SomePassword123"},
    )

    assert response.status_code == 401
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["type"] == "about:blank"
    assert body["title"] == "Credenciales inválidas"
    assert body["status"] == 401
    assert body["detail"] == "El correo electrónico o la contraseña son incorrectos"
    assert body["instance"] == "/sessions"

    # CA 2 and CA 3 must return identical responses
    assert response.json() == ref_response.json()


def test_login_validation_error_ca_input(client: TestClient) -> None:
    """Body malformado o campos faltantes retornan 422 problem+json."""
    response = client.post(
        "/sessions",
        json={"email": "not-an-email"},
    )
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["status"] == 422


def test_refresh_session_success_ca4(client: TestClient, session: Session) -> None:
    """CA 4: Renovar access token con refresh token valido."""
    create_user_helper(
        session, email="refresh@example.com", password="ValidPassword123"
    )

    login_resp = client.post(
        "/sessions",
        json={"email": "refresh@example.com", "password": "ValidPassword123"},
    )
    refresh_token = login_resp.json()["data"]["refreshToken"]

    refresh_resp = client.post(
        "/sessions/refresh",
        json={"refreshToken": refresh_token},
    )

    assert refresh_resp.status_code == 200
    data = refresh_resp.json()["data"]
    assert data["user"]["email"] == "refresh@example.com"
    assert isinstance(data["accessToken"], str)
    assert isinstance(data["refreshToken"], str)
    # Refresh token was rotated
    assert data["refreshToken"] != refresh_token


def test_refresh_session_expired_or_invalid_ca4(client: TestClient) -> None:
    """CA 4: Intento de renovar sesion con refresh token invalido retorna 401."""
    response = client.post(
        "/sessions/refresh",
        json={"refreshToken": "completely.invalid.token"},
    )
    assert response.status_code == 401
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["status"] == 401
    assert body["title"] == "Sesión inválida"
    assert body["instance"] == "/sessions/refresh"


def test_logout_success_ca5(client: TestClient, session: Session) -> None:
    """CA 5: Cierre de sesion invalida la sesion actual y retorna 204."""
    create_user_helper(session, email="logout@example.com", password="ValidPassword123")

    login_resp = client.post(
        "/sessions",
        json={"email": "logout@example.com", "password": "ValidPassword123"},
    )
    access_token = login_resp.json()["data"]["accessToken"]

    # DELETE /sessions with Bearer token
    logout_resp = client.delete(
        "/sessions",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert logout_resp.status_code == 204
    assert logout_resp.text == ""


def test_logout_rejects_token_reuse_ca5(client: TestClient, session: Session) -> None:
    """CA 5: Rechaza reutilizar ese token para acciones autenticadas posteriores."""
    create_user_helper(session, email="reuse@example.com", password="ValidPassword123")

    login_resp = client.post(
        "/sessions",
        json={"email": "reuse@example.com", "password": "ValidPassword123"},
    )
    access_token = login_resp.json()["data"]["accessToken"]
    refresh_token = login_resp.json()["data"]["refreshToken"]

    # First logout succeeds
    first_logout = client.delete(
        "/sessions",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert first_logout.status_code == 204

    # Reusing the same access token to logout again must be rejected with 401
    second_logout = client.delete(
        "/sessions",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert second_logout.status_code == 401
    assert second_logout.headers["content-type"] == "application/problem+json"
    body = second_logout.json()
    assert body["status"] == 401
    assert body["title"] == "Sesión inválida"

    # Reusing the refresh token of that invalidated session must also fail
    refresh_attempt = client.post(
        "/sessions/refresh",
        json={"refreshToken": refresh_token},
    )
    assert refresh_attempt.status_code == 401
    assert refresh_attempt.headers["content-type"] == "application/problem+json"


def test_logout_without_token_returns_401(client: TestClient) -> None:
    """Llamar a DELETE /sessions sin header de autorizacion retorna 401 problem+json."""
    response = client.delete("/sessions")
    assert response.status_code == 401
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["status"] == 401
    assert body["title"] == "Sesión inválida"


def test_logout_revokes_token_in_redis_store(
    client: TestClient, session: Session, mock_revocation_store: MagicMock
) -> None:
    """Verifica que DELETE /sessions revoca el JTI del access token en Redis."""
    create_user_helper(
        session, email="redis_revocation@example.com", password="ValidPassword123"
    )

    login_resp = client.post(
        "/sessions",
        json={"email": "redis_revocation@example.com", "password": "ValidPassword123"},
    )
    access_token = login_resp.json()["data"]["accessToken"]
    payload = decode_token(access_token)
    assert payload is not None
    expected_jti = payload["jti"]

    logout_resp = client.delete(
        "/sessions",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert logout_resp.status_code == 204
    mock_revocation_store.revoke_token.assert_called_once()
    kwargs = mock_revocation_store.revoke_token.call_args.kwargs
    assert kwargs["jti"] == expected_jti
    assert kwargs["ttl_seconds"] > 0
