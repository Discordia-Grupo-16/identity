from typing import Protocol

from app.core.config import get_settings

# Environments where printing the link to stdout is acceptable.
CONSOLE_SENDER_ENVIRONMENTS = {"development", "test"}


class EmailSender(Protocol):
    def send_password_reset(self, to: str, link: str) -> None: ...


class ConsoleEmailSender:
    """Writes the link to stdout. Local development only: see get_email_sender."""

    def send_password_reset(self, to: str, link: str) -> None:
        print(f"[password reset] to={to} link={link}", flush=True)


def get_email_sender() -> EmailSender:
    """FastAPI dependency. Also called at startup so a bad setup fails fast."""
    settings = get_settings()
    provider = settings.EMAIL_PROVIDER.lower()
    if provider == "console":
        if settings.ENVIRONMENT not in CONSOLE_SENDER_ENVIRONMENTS:
            raise RuntimeError(
                "EMAIL_PROVIDER=console solo se permite con ENVIRONMENT=development "
                "o test; configurá un proveedor de email real."
            )
        return ConsoleEmailSender()
    raise RuntimeError(f"EMAIL_PROVIDER desconocido: {settings.EMAIL_PROVIDER!r}")
