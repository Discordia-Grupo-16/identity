import secrets
from datetime import datetime, timedelta, timezone

from fastapi import BackgroundTasks

from app.core.config import get_settings
from app.core.logging import logger
from app.core.security import hash_token
from app.domains.password_resets.repositories import PasswordResetRepository
from app.domains.password_resets.schemas import PasswordResetAccepted
from app.domains.users.repositories import UserRepository
from app.domains.users.services import is_suspended
from app.integrations.email import EmailSender

PASSWORD_RESET_TOKEN_TTL = timedelta(hours=1)
ACCEPTED_MESSAGE = (
    "Si el correo está registrado, te va a llegar un link para cambiar la contraseña."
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
    ):
        self.repository = repository
        self.user_repository = user_repository
        self.email_sender = email_sender

    def request_reset(
        self, email: str, background_tasks: BackgroundTasks
    ) -> PasswordResetAccepted:
        """CA1 and CA4: the answer is the same for any account, so it leaks nothing.

        The email goes out in a background task so the response time does not
        reveal whether the account exists.
        """
        user = self.user_repository.get_by_email(email.lower().strip())
        if user is not None and not is_suspended(user):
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
