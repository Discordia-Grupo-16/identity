import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi import status
from sqlalchemy import update
from sqlmodel import Session, col, select

from app.core.config import get_settings
from app.core.error import ProblemException
from app.core.security import decode_token, get_password_hash
from app.domains.sessions.models import UserSession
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
    assert exc_info.value.detail_message == "La sesión ha expirado o ha sido revocada"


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


def _live_session(service: SessionService, user: User):
    result = service.create_session_for_user(user)
    jti = decode_token(result.accessToken)["jti"]
    return service.session_repository.get_by_access_token_jti(jti)


def test_revoke_if_account_suspended_does_nothing_for_an_active_account(
    user_and_services,
):
    created_user, service = user_and_services
    service.token_revocation_store = MagicMock()
    user_session = _live_session(service, created_user)

    assert service._revoke_if_account_suspended(user_session) is False

    assert user_session.is_revoked is False
    service.token_revocation_store.revoke_token.assert_not_called()


def test_revoke_if_account_suspended_revokes_session_and_denylists_jti(
    user_and_services,
):
    created_user, service = user_and_services
    service.token_revocation_store = MagicMock()
    user_session = _live_session(service, created_user)
    jti = user_session.access_token_jti
    created_user.suspended_at = datetime.now(timezone.utc)
    service.user_repository.update(created_user)

    assert service._revoke_if_account_suspended(user_session) is True

    assert user_session.is_revoked is True
    service.token_revocation_store.revoke_token.assert_called_once_with(
        jti=jti, ttl_seconds=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )


def test_revoke_if_account_suspended_is_idempotent_when_suspend_already_revoked(
    user_and_services,
):
    created_user, service = user_and_services
    service.token_revocation_store = MagicMock()
    user_session = _live_session(service, created_user)
    created_user.suspended_at = datetime.now(timezone.utc)
    service.user_repository.update(created_user)
    service.session_repository.revoke(user_session)
    revoked_at = user_session.revoked_at

    assert service._revoke_if_account_suspended(user_session) is True

    assert user_session.is_revoked is True
    assert user_session.revoked_at == revoked_at
    service.token_revocation_store.revoke_token.assert_called_once()


def test_login_in_flight_during_suspension_leaves_no_live_session(user_and_services):
    """R17: the first is_suspended check passes, then the suspension commits."""
    created_user, service = user_and_services
    service.token_revocation_store = MagicMock()

    def passes_then_suspension_commits(user):
        created_user.suspended_at = datetime.now(timezone.utc)
        service.user_repository.update(created_user)
        return False

    with patch(
        "app.domains.sessions.services.is_suspended",
        side_effect=passes_then_suspension_commits,
    ):
        with pytest.raises(ProblemException) as exc_info:
            service.login(
                LoginRequest(email=created_user.email, password="ValidPass123")
            )

    assert exc_info.value.status_code == status.HTTP_403_FORBIDDEN
    assert exc_info.value.title == "Cuenta suspendida"
    sessions = service.session_repository.session.exec(
        select(UserSession).where(UserSession.user_id == created_user.id)
    ).all()
    assert len(sessions) == 1
    assert all(s.is_revoked for s in sessions)
    service.token_revocation_store.revoke_token.assert_called_once_with(
        jti=sessions[0].access_token_jti,
        ttl_seconds=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


def test_login_active_account_does_not_revoke_its_session(user_and_services):
    created_user, service = user_and_services
    service.token_revocation_store = MagicMock()

    service.login(LoginRequest(email=created_user.email, password="ValidPass123"))

    service.token_revocation_store.revoke_token.assert_not_called()
    sessions = service.session_repository.session.exec(
        select(UserSession).where(UserSession.user_id == created_user.id)
    ).all()
    assert len(sessions) == 1 and not sessions[0].is_revoked


def _refresh_during_suspension(service, user, *, suspend_revokes_session):
    """Refresh whose is_suspended check passes right before the suspension commits.

    The suspension runs in ANOTHER Session, like the real suspend() (another
    request), so the refresh's Session keeps its stale view of the rows.
    """
    service.token_revocation_store = MagicMock()
    main_session = service.session_repository.session
    user_id = user.id
    result = service.create_session_for_user(user)
    old_jti = decode_token(result.accessToken)["jti"]
    now = datetime.now(timezone.utc)

    def passes_then_suspension_commits(_user):
        with Session(main_session.get_bind()) as other:
            other.exec(
                update(User).where(col(User.id) == user_id).values(suspended_at=now)
            )
            if suspend_revokes_session:
                other.exec(
                    update(UserSession)
                    .where(col(UserSession.access_token_jti) == old_jti)
                    .values(is_revoked=True, revoked_at=now)
                )
            other.commit()
        # The refresh still holds the row as it read it: not revoked.
        stale = service.session_repository.get_by_access_token_jti(old_jti)
        assert stale.is_revoked is False
        return False

    with patch(
        "app.domains.sessions.services.is_suspended",
        side_effect=passes_then_suspension_commits,
    ):
        with pytest.raises(ProblemException) as exc_info:
            service.refresh_session(
                RefreshSessionRequest(refreshToken=result.refreshToken)
            )

    with Session(main_session.get_bind()) as fresh:
        row = fresh.exec(
            select(UserSession).where(UserSession.user_id == user_id)
        ).one()
        fresh.expunge(row)
    return exc_info.value, row, old_jti, now


@pytest.mark.parametrize("suspend_revokes_session", [False, True])
def test_refresh_in_flight_during_suspension_leaves_no_live_token(
    user_and_services, suspend_revokes_session
):
    created_user, service = user_and_services

    error, user_session, old_jti, suspended_now = _refresh_during_suspension(
        service, created_user, suspend_revokes_session=suspend_revokes_session
    )

    assert error.status_code == status.HTTP_401_UNAUTHORIZED
    assert error.title == "Sesión expirada"
    # Read back from the database, not from the refresh's Session: its UPDATE must
    # not have overwritten the is_revoked=True that suspend() wrote (lost update).
    assert user_session.is_revoked is True
    assert user_session.revoked_at is not None
    if suspend_revokes_session:
        # A rewrite of the row (even healed back to True by the re-check) would
        # leave a newer revoked_at than the one suspend() wrote.
        assert user_session.revoked_at == suspended_now
    new_jti = user_session.access_token_jti
    assert new_jti != old_jti
    service.token_revocation_store.revoke_token.assert_called_once_with(
        jti=new_jti, ttl_seconds=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )
