import uuid
from datetime import datetime, timedelta, timezone

from fastapi import status

from app.core.config import get_settings
from app.core.crypto import decrypt_secret
from app.core.error import ProblemException
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_token,
    verify_password,
)
from app.domains.federated_identities.repositories import (
    FederatedIdentityRepository,
)
from app.domains.mfa.repositories import MfaRepository
from app.domains.mfa.services import consume_recovery_code, totp_step
from app.domains.sessions.models import UserSession
from app.domains.sessions.repositories import SessionRepository
from app.domains.sessions.schemas import (
    AuthResult,
    GoogleLoginRequest,
    LoginRequest,
    MfaChallenge,
    MfaLoginRequest,
    MfaLoginResult,
    RefreshSessionRequest,
    UserResponse,
)
from app.domains.users.models import User
from app.domains.users.repositories import UserRepository
from app.domains.users.services import is_suspended
from app.integrations.google import (
    GoogleTokenVerifier,
    GoogleUnavailableError,
    InvalidGoogleTokenError,
)
from app.integrations.redis import (
    AttemptLimiter,
    MfaChallengeStore,
    TokenRevocationStore,
)

GOOGLE_PROVIDER = "google"
NAME_MAX_LENGTH = 80

LOGIN_FAILURES_ACTION = "login"
LOGIN_MAX_FAILURES = 10
LOGIN_FAILURES_WINDOW_SECONDS = 15 * 60


def _is_expired(expires_at: datetime) -> bool:
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at < datetime.now(timezone.utc)


def _suspended_account_error() -> ProblemException:
    return ProblemException(
        status_code=status.HTTP_403_FORBIDDEN,
        title="Cuenta suspendida",
        detail="Tu cuenta está suspendida. Si creés que es un error, contactá al equipo de Discordia.",
    )


def _session_expired_error() -> ProblemException:
    return ProblemException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        title="Sesión expirada",
        detail="La sesión ha expirado o ha sido revocada",
    )


def _wrong_mfa_code_error() -> ProblemException:
    return ProblemException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        title="Código no válido",
        detail="El código no es válido.",
    )


def _mfa_challenge_expired_error() -> ProblemException:
    # Different `detail` from the wrong code, so the client knows to go back to the login.
    return ProblemException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        title="Verificación vencida",
        detail="La verificación venció. Volvé a iniciar sesión.",
    )


def _invalid_google_token_error() -> ProblemException:
    return ProblemException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        title="Cuenta de Google no válida",
        detail="No pudimos validar tu cuenta de Google. Probá de nuevo o ingresá con tu correo y contraseña.",
    )


def _google_unavailable_error() -> ProblemException:
    # SCRUM-21 CA3: the client keeps the email and password form on screen.
    return ProblemException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        title="Google no disponible",
        detail="No pudimos conectar con Google. Ingresá con tu correo y contraseña.",
    )


class SessionService:
    def __init__(
        self,
        session_repository: SessionRepository,
        user_repository: UserRepository,
        token_revocation_store: TokenRevocationStore | None = None,
        attempt_limiter: AttemptLimiter | None = None,
        mfa_repository: MfaRepository | None = None,
        mfa_store: MfaChallengeStore | None = None,
        google_verifier: GoogleTokenVerifier | None = None,
        federated_repository: FederatedIdentityRepository | None = None,
    ):
        self.session_repository = session_repository
        self.user_repository = user_repository
        self.token_revocation_store = token_revocation_store
        self.attempt_limiter = attempt_limiter
        self.mfa_repository = mfa_repository
        self.mfa_store = mfa_store
        self.google_verifier = google_verifier
        self.federated_repository = federated_repository

    def create_session_for_user(self, user: User) -> AuthResult:
        auth_result, _ = self._create_session(user)
        return auth_result

    def _create_session(self, user: User) -> tuple[AuthResult, UserSession]:
        settings = get_settings()
        access_jti = str(uuid.uuid4())
        refresh_jti = str(uuid.uuid4())

        access_token, expires_in = create_access_token(
            user_id=user.id,
            role=user.role,
            jti=access_jti,
        )
        refresh_token = create_refresh_token(user_id=user.id, jti=refresh_jti)
        rf_hash = hash_token(refresh_token)

        expires_at = datetime.now(timezone.utc) + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )

        user_session = UserSession(
            user_id=user.id,
            access_token_jti=access_jti,
            refresh_token_hash=rf_hash,
            expires_at=expires_at,
        )
        user_session = self.session_repository.create(user_session)

        user_response = UserResponse(
            id=user.id,
            email=user.email,
            name=user.name,
            role=user.role,
            avatarUrl=user.avatar_url,
            bio=user.bio,
            createdAt=user.created_at,
        )

        auth_result = AuthResult(
            user=user_response,
            accessToken=access_token,
            refreshToken=refresh_token,
            expiresIn=expires_in,
        )
        return auth_result, user_session

    def _revoke_if_account_suspended(self, user_session: UserSession) -> bool:
        """Re-check the suspension after the session was committed (SCRUM-81, R17).

        If the account got suspended in between, revoke this session and denylist
        its access jti with the same TTL `suspend()` uses. Idempotent: a session
        that `suspend()` already revoked is not revoked again, and the denylist
        entry is just rewritten.
        """
        suspended_at = self.user_repository.read_suspended_at_for_share(
            user_session.user_id
        )
        if suspended_at is None:
            return False

        if not user_session.is_revoked:
            self.session_repository.revoke(user_session)
        if self.token_revocation_store and user_session.access_token_jti:
            self.token_revocation_store.revoke_token(
                jti=user_session.access_token_jti,
                ttl_seconds=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            )
        return True

    def login(self, request: LoginRequest) -> AuthResult | MfaChallenge:
        normalized_email = str(request.email).lower().strip()

        # Counts the typed email, registered or not, so the 429 reveals nothing.
        if (
            self.attempt_limiter is not None
            and self.attempt_limiter.count(LOGIN_FAILURES_ACTION, normalized_email)
            >= LOGIN_MAX_FAILURES
        ):
            raise ProblemException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                title="Demasiados intentos",
                detail="Demasiados intentos. Probá de nuevo en unos minutos.",
            )

        user = self.user_repository.get_by_email(normalized_email)

        # CA 2 & CA 3: Same generic error for both non-existent user and wrong password
        # An account created with Google has no password: it fails like a wrong one.
        if (
            user is None
            or user.hashed_password is None
            or not verify_password(request.password, user.hashed_password)
        ):
            if self.attempt_limiter is not None:
                self.attempt_limiter.hit(
                    LOGIN_FAILURES_ACTION,
                    normalized_email,
                    LOGIN_FAILURES_WINDOW_SECONDS,
                )
            raise ProblemException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                title="Credenciales inválidas",
                detail="El correo electrónico o la contraseña son incorrectos",
            )
        if self.attempt_limiter is not None:
            self.attempt_limiter.reset(LOGIN_FAILURES_ACTION, normalized_email)

        # Checked after the password so an account's status is not revealed to
        # someone who does not know its credentials.
        if is_suspended(user):
            raise _suspended_account_error()

        return self._second_factor_or_session(user)

    def _second_factor_or_session(self, user: User) -> AuthResult | MfaChallenge:
        # SCRUM-23 CA2: with 2FA on, the first factor alone does not open a session.
        if (
            self.mfa_repository is not None
            and self.mfa_store is not None
            and self.mfa_repository.is_enabled(user.id)
        ):
            return MfaChallenge(mfaToken=self.mfa_store.create(user.id))

        return self._open_session(user)

    def login_with_google(
        self, request: GoogleLoginRequest
    ) -> AuthResult | MfaChallenge:
        """SCRUM-21: sign in (or up) with a Google ID token."""
        if self.google_verifier is None or self.federated_repository is None:
            raise RuntimeError("SessionService sin soporte de Google")
        try:
            profile = self.google_verifier.verify(request.idToken)
        except GoogleUnavailableError:
            raise _google_unavailable_error() from None
        except InvalidGoogleTokenError:
            raise _invalid_google_token_error() from None
        # An unverified address proves nothing about who owns it, so it must
        # neither create an account nor attach itself to an existing one.
        if not profile.email_verified:
            raise _invalid_google_token_error()

        user: User | None = None
        identity = self.federated_repository.get(GOOGLE_PROVIDER, profile.subject)
        if identity is not None:
            user = self.user_repository.get_by_id(identity.user_id)
        if user is None:
            email = profile.email.lower().strip()
            # CA2: the same verified email links to the existing account.
            user = self.user_repository.get_by_email(email)
            if user is None:
                # CA1: a new account, without a password.
                name = (profile.name or email.split("@")[0]).strip()
                user = self.user_repository.create_or_get_by_email(
                    User(
                        email=email,
                        name=name[:NAME_MAX_LENGTH] or email[:NAME_MAX_LENGTH],
                        hashed_password=None,
                        role="user",
                    )
                )
            self.federated_repository.link(GOOGLE_PROVIDER, profile.subject, user.id)

        if is_suspended(user):
            raise _suspended_account_error()
        return self._second_factor_or_session(user)

    def _open_session(self, user: User) -> AuthResult:
        auth_result, user_session = self._create_session(user)
        # R17: the suspension may have committed after the check above and before
        # our session existed, so `suspend()` did not see it. Re-check now.
        if self._revoke_if_account_suspended(user_session):
            raise _suspended_account_error()
        return auth_result

    def verify_mfa(self, request: MfaLoginRequest) -> MfaLoginResult:
        """Second step of the login (SCRUM-23 CA2, CA3, CA4)."""
        if self.mfa_repository is None or self.mfa_store is None:
            raise RuntimeError("SessionService sin soporte de 2FA")
        token = request.mfaToken
        user_id = self.mfa_store.get_user_id(token)
        if user_id is None:
            raise _mfa_challenge_expired_error()
        user = self.user_repository.get_by_id(user_id)
        mfa = self.mfa_repository.get(user_id)
        if user is None or mfa is None or mfa.enabled_at is None:
            # 2FA was switched off (or the account deleted) in between.
            self.mfa_store.consume(token)
            raise _mfa_challenge_expired_error()

        now = datetime.now(timezone.utc)
        accepted_step: int | None = None
        if request.code is not None:
            step = totp_step(decrypt_secret(mfa.secret_encrypted), request.code)
            last = self.mfa_store.last_step(user_id)
            # Anti-replay: not the last accepted step, nor an older one.
            if step is not None and (last is None or step > last):
                accepted_step = step
            valid = accepted_step is not None
        else:
            assert request.recoveryCode is not None
            valid = consume_recovery_code(
                self.mfa_repository, user_id, request.recoveryCode, now
            )

        if not valid:
            self.mfa_store.register_failure(token)
            raise _wrong_mfa_code_error()

        if is_suspended(user):
            self.mfa_store.consume(token)
            raise _suspended_account_error()
        # Claims the token: if a parallel request already used it, this one loses.
        if not self.mfa_store.consume(token):
            raise _mfa_challenge_expired_error()
        if accepted_step is not None:
            self.mfa_store.mark_step(user_id, accepted_step)

        auth_result = self._open_session(user)
        result = MfaLoginResult(**auth_result.model_dump())
        if request.recoveryCode is not None:
            # Set only here: the response leaves the field out otherwise.
            result.recoveryCodesRemaining = (
                self.mfa_repository.count_unused_recovery_codes(user_id)
            )
        return result

    def refresh_session(self, request: RefreshSessionRequest) -> AuthResult:
        refresh_token_str = request.refreshToken.strip()
        payload = decode_token(refresh_token_str)
        if payload is None or payload.get("token_type") != "refresh":
            raise ProblemException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                title="Sesión inválida",
                detail="El token de actualización es inválido o ha expirado",
            )

        rf_hash = hash_token(refresh_token_str)
        session = self.session_repository.get_by_refresh_token_hash(rf_hash)

        if session is None or session.is_revoked or _is_expired(session.expires_at):
            raise ProblemException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                title="Sesión expirada",
                detail="La sesión ha expirado o ha sido revocada",
            )

        user = self.user_repository.get_by_id(session.user_id)
        if user is None:
            raise ProblemException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                title="Sesión inválida",
                detail="Usuario no encontrado",
            )
        # Closes a race: a refresh that read the session just before the
        # suspension revoked it would otherwise mint an access token that is
        # not in the denylist.
        if is_suspended(user):
            raise _session_expired_error()

        settings = get_settings()
        new_access_jti = str(uuid.uuid4())
        new_refresh_jti = str(uuid.uuid4())

        new_access_token, expires_in = create_access_token(
            user_id=user.id,
            role=user.role,
            jti=new_access_jti,
        )
        new_refresh_token = create_refresh_token(user_id=user.id, jti=new_refresh_jti)
        new_rf_hash = hash_token(new_refresh_token)

        now = datetime.now(timezone.utc)
        session.access_token_jti = new_access_jti
        session.refresh_token_hash = new_rf_hash
        session.expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        self.session_repository.update(session)
        # R17: the suspension may have committed after the check above, so a
        # `suspend()` that already ran did not denylist the NEW access jti. The
        # session now holds it, so this revokes and denylists exactly that one.
        if self._revoke_if_account_suspended(session):
            raise _session_expired_error()

        user_response = UserResponse(
            id=user.id,
            email=user.email,
            name=user.name,
            role=user.role,
            avatarUrl=user.avatar_url,
            bio=user.bio,
            createdAt=user.created_at,
        )

        return AuthResult(
            user=user_response,
            accessToken=new_access_token,
            refreshToken=new_refresh_token,
            expiresIn=expires_in,
        )

    def logout(self, bearer_token: str | None) -> None:
        if not bearer_token:
            raise ProblemException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                title="Sesión inválida",
                detail="No hay sesión activa o el token ya es inválido",
            )

        token = bearer_token.strip()
        payload = decode_token(token)
        if payload is None:
            raise ProblemException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                title="Sesión inválida",
                detail="No hay sesión activa o el token ya es inválido",
            )

        jti = payload.get("jti")
        session = None
        if jti:
            session = self.session_repository.get_by_access_token_jti(jti)

        if session is None:
            rf_hash = hash_token(token)
            session = self.session_repository.get_by_refresh_token_hash(rf_hash)

        if session is None or session.is_revoked:
            raise ProblemException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                title="Sesión inválida",
                detail="No hay sesión activa o el token ya es inválido",
            )

        self.session_repository.revoke(session)

        # Invalidate access token JTI in Redis (ADR-0010)
        access_jti = session.access_token_jti or payload.get("jti")
        exp = payload.get("exp")
        now = int(datetime.now(timezone.utc).timestamp())
        if self.token_revocation_store and access_jti and exp:
            remaining_ttl = int(exp) - now
            self.token_revocation_store.revoke_token(
                jti=str(access_jti),
                ttl_seconds=remaining_ttl,
            )
