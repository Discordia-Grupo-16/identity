import secrets
from datetime import datetime, timedelta, timezone

from fastapi import BackgroundTasks, status

from app.core.config import get_settings
from app.core.error import ProblemException
from app.core.logging import logger
from app.core.security import get_password_hash, hash_token
from app.domains.password_resets.repositories import PasswordResetRepository
from app.domains.password_resets.schemas import PasswordResetAccepted
from app.domains.users.repositories import UserRepository
from app.domains.users.services import is_suspended
from app.integrations.email import EmailSender
from app.integrations.redis import AttemptLimiter, TokenRevocationStore

PASSWORD_RESET_TOKEN_TTL = timedelta(hours=1)
RESET_REQUEST_ACTION = "password-reset"
RESET_REQUEST_MAX_PER_WINDOW = 3
RESET_REQUEST_WINDOW_SECONDS = 60 * 60
ACCEPTED_MESSAGE = (
    "Si el correo está registrado, te va a llegar un link para cambiar la contraseña."
)


def _invalid_link_error() -> ProblemException:
    return ProblemException(
        status_code=status.HTTP_400_BAD_REQUEST,
        title="Enlace no válido",
        detail="El enlace no es válido o ya venció.",
    )


def _send_reset_email(sender: EmailSender, to: str, link: str) -> None:
    """Runs after the response; a provider failure is logged, never raised."""
    try:
        sender.send_password_reset(to, link)
    except Exception:
        logger.exception("password reset email failed")


class PasswordResetService:
    def __init__(
        self,
        repository: PasswordResetRepository,
        user_repository: UserRepository,
        email_sender: EmailSender,
        revocation_store: TokenRevocationStore,
        attempt_limiter: AttemptLimiter,
    ):
        self.repository = repository
        self.user_repository = user_repository
        self.email_sender = email_sender
        self.revocation_store = revocation_store
        self.attempt_limiter = attempt_limiter

    def request_reset(
        self, email: str, background_tasks: BackgroundTasks
    ) -> PasswordResetAccepted:
        """CA1 and CA4: the answer is the same for any account, so it leaks nothing.

        The email goes out in a background task so the response time does not
        reveal whether the account exists.

        CA5: past 3 requests an hour for the same email nothing is sent, and the
        answer stays the same 202. A 429 only for existing accounts would reveal
        them, so every email is counted, registered or not.
        """
        normalized_email = email.lower().strip()
        attempts = self.attempt_limiter.hit(
            RESET_REQUEST_ACTION, normalized_email, RESET_REQUEST_WINDOW_SECONDS
        )
        user = self.user_repository.get_by_email(normalized_email)
        if (
            user is not None
            and not is_suspended(user)
            and attempts <= RESET_REQUEST_MAX_PER_WINDOW
        ):
            token = secrets.token_urlsafe(32)
            now = datetime.now(timezone.utc)
            self.repository.issue(
                user.id, hash_token(token), now + PASSWORD_RESET_TOKEN_TTL, now
            )
            # The token travels in the fragment, so it never reaches an access log.
            link = f"{get_settings().PASSWORD_RESET_URL}#token={token}"
            background_tasks.add_task(
                _send_reset_email, self.email_sender, user.email, link
            )
        return PasswordResetAccepted(message=ACCEPTED_MESSAGE)

    def check(self, token: str) -> None:
        """CA2: the same error for an unknown, expired or used token. Spends nothing."""
        if not self.repository.is_usable(hash_token(token), datetime.now(timezone.utc)):
            raise _invalid_link_error()

    def confirm(self, token: str, new_password: str) -> None:
        """CA3: new password, spent token and revoked sessions in one transaction.

        The sessions' access tokens go to the Redis denylist only after the commit,
        like the suspension does, so a rolled-back reset never denylists anything.
        """
        jtis = self.repository.reset_password(
            hash_token(token),
            get_password_hash(new_password),
            datetime.now(timezone.utc),
        )
        if jtis is None:
            raise _invalid_link_error()

        for jti in jtis:
            self.revocation_store.revoke_token(
                jti=jti, ttl_seconds=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60
            )
