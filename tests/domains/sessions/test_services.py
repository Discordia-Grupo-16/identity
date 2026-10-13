import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from fastapi import status
from sqlmodel import Session

from app.core.error import ProblemException
from app.core.security import decode_token, get_password_hash
from app.domains.sessions.repositories import SessionRepository
from app.domains.sessions.schemas import LoginRequest, RefreshSessionRequest
from app.domains.sessions.services import SessionService
from app.domains.users.models import User
from app.domains.users.repositories import UserRepository


@pytest.fixture
def user_and_services(session: Session):
    user_repo = UserRepository(session)
    session_repo = SessionRepository(session)
    service = SessionService(session_repository=session_repo, user_repository=user_repo)

    test_user = User(
        email="session.test@example.com",
        name="Session Tester",
        hashed_password=get_password_hash("ValidPass123"),
        role="user",
    )
    created_user = user_repo.create(test_user)
    return created_user, service


def test_service_login_success(user_and_services):
    created_user, service = user_and_services

    result = service.login(
        LoginRequest(email=created_user.email, password="ValidPass123")
    )
    assert result.user.email == created_user.email
    assert result.accessToken
    assert result.refreshToken
    assert result.expiresIn > 0


def test_service_login_wrong_password(user_and_services):
    created_user, service = user_and_services

    with pytest.raises(ProblemException) as exc_info:
        service.login(
            LoginRequest(email=created_user.email, password="WrongPassword999")
        )
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc_info.value.title == "Credenciales inválidas"
    assert (
        exc_info.value.detail_message
        == "El correo electrónico o la contraseña son incorrectos"
    )


def test_service_login_user_not_found(user_and_services):
    _, service = user_and_services

    with pytest.raises(ProblemException) as exc_info:
        service.login(
            LoginRequest(email="nonexistent@example.com", password="AnyPassword123")
        )
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc_info.value.title == "Credenciales inválidas"
    assert (
        exc_info.value.detail_message
        == "El correo electrónico o la contraseña son incorrectos"
    )


def _suspend(session: Session, user: User) -> None:
    user.suspended_at = datetime.now(timezone.utc)
    session.add(user)
    session.commit()


def test_service_login_suspended_user_returns_403_scrum81_ca1(
    user_and_services, session: Session
):
    created_user, service = user_and_services
    _suspend(session, created_user)

    with pytest.raises(ProblemException) as exc_info:
        service.login(LoginRequest(email=created_user.email, password="ValidPass123"))
    assert exc_info.value.status_code == status.HTTP_403_FORBIDDEN
    assert exc_info.value.title == "Cuenta suspendida"


def test_service_login_suspended_user_wrong_password_returns_401(
    user_and_services, session: Session
):
    """The 403 must not leak the account status to someone without the password."""
    created_user, service = user_and_services
    _suspend(session, created_user)

    with pytest.raises(ProblemException) as exc_info:
        service.login(
            LoginRequest(email=created_user.email, password="WrongPassword999")
        )
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc_info.value.title == "Credenciales inválidas"


def test_service_refresh_rejected_for_suspended_user_scrum81_ca2(
    user_and_services, session: Session
):
    created_user, service = user_and_services
    login_result = service.login(
        LoginRequest(email=created_user.email, password="ValidPass123")
    )
    _suspend(session, created_user)

    with pytest.raises(ProblemException) as exc_info:
        service.refresh_session(
            RefreshSessionRequest(refreshToken=login_result.refreshToken)
        )
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc_info.value.title == "Sesión expirada"
    assert (
        exc_info.value.detail_message == "La sesión ha expirado o ha sido revocada"
    )


def test_service_refresh_session_success(user_and_services):
    created_user, service = user_and_services

    login_result = service.login(
        LoginRequest(email=created_user.email, password="ValidPass123")
    )

    refresh_result = service.refresh_session(
        RefreshSessionRequest(refreshToken=login_result.refreshToken)
    )
    assert refresh_result.user.email == created_user.email
    assert refresh_result.accessToken
    assert refresh_result.refreshToken
    # Refresh token was rotated
    assert refresh_result.refreshToken != login_result.refreshToken


def test_service_refresh_session_invalid_token(user_and_services):
    _, service = user_and_services

    with pytest.raises(ProblemException) as exc_info:
        service.refresh_session(
            RefreshSessionRequest(refreshToken="invalid.token.here")
        )
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc_info.value.title == "Sesión inválida"


def test_service_logout_and_prevent_reuse(user_and_services):
    created_user, service = user_and_services

    login_result = service.login(
        LoginRequest(email=created_user.email, password="ValidPass123")
    )

    # Logout with accessToken
    service.logout(login_result.accessToken)

    # Attempting to logout again with the same token must fail
    with pytest.raises(ProblemException) as exc_info:
        service.logout(login_result.accessToken)
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc_info.value.title == "Sesión inválida"

    # Attempting to refresh with the revoked session must fail
    with pytest.raises(ProblemException) as exc_info:
        service.refresh_session(
            RefreshSessionRequest(refreshToken=login_result.refreshToken)
        )
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert exc_info.value.title == "Sesión expirada"


def test_service_logout_invalid_or_empty_token(user_and_services):
    _, service = user_and_services

    with pytest.raises(ProblemException) as exc_info:
        service.logout(None)
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED

    with pytest.raises(ProblemException) as exc_info:
        service.logout("not.a.valid.jwt")
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED


def test_service_logout_with_refresh_token(user_and_services):
    created_user, service = user_and_services

    login_result = service.login(
        LoginRequest(email=created_user.email, password="ValidPass123")
    )

    # Logout using the refresh token as Bearer
    service.logout(login_result.refreshToken)

    # Subsequent refresh must fail
    with pytest.raises(ProblemException) as exc_info:
        service.refresh_session(
            RefreshSessionRequest(refreshToken=login_result.refreshToken)
        )
    assert exc_info.value.status_code == status.HTTP_401_UNAUTHORIZED


def test_service_repository_get_by_id(session: Session):
    session_repo = SessionRepository(session)
    assert session_repo.get_by_id(uuid.uuid4()) is None


def test_service_logout_calls_revocation_store(user_and_services):
    created_user, service = user_and_services
    mock_revocation_store = MagicMock()
    service.token_revocation_store = mock_revocation_store

    login_result = service.login(
        LoginRequest(email=created_user.email, password="ValidPass123")
    )
    access_token = login_result.accessToken
    payload = decode_token(access_token)
    assert payload is not None
    expected_jti = payload["jti"]

    service.logout(access_token)

    mock_revocation_store.revoke_token.assert_called_once()
    kwargs = mock_revocation_store.revoke_token.call_args.kwargs
    assert kwargs["jti"] == expected_jti
    assert kwargs["ttl_seconds"] > 0
