import html
from typing import Protocol

import httpx

from app.core.config import get_settings

# Environments where printing the link to stdout is acceptable.
CONSOLE_SENDER_ENVIRONMENTS = {"development", "test"}


class EmailSender(Protocol):
    def send_password_reset(self, to: str, link: str) -> None: ...


class ConsoleEmailSender:
    """Writes the link to stdout. Local development only: see get_email_sender."""

    def send_password_reset(self, to: str, link: str) -> None:
        print(f"[password reset] to={to} link={link}", flush=True)


BREVO_SEND_URL = "https://api.brevo.com/v3/smtp/email"
BREVO_TIMEOUT_SECONDS = 10.0
SENDER_NAME = "Discordia"
PASSWORD_RESET_SUBJECT = "Recuperá tu contraseña de Discordia"


class BrevoEmailSender:
    """Sends through Brevo's transactional API. EMAIL_FROM must be a verified sender there."""

    def __init__(
        self, api_key: str, from_email: str, client: httpx.Client | None = None
    ) -> None:
        self.api_key = api_key
        self.from_email = from_email
        self.client = client if client is not None else httpx.Client()

    def send_password_reset(self, to: str, link: str) -> None:
        safe_link = html.escape(link, quote=True)
        response = self.client.post(
            BREVO_SEND_URL,
            headers={"api-key": self.api_key, "accept": "application/json"},
            json={
                "sender": {"name": SENDER_NAME, "email": self.from_email},
                "to": [{"email": to}],
                "subject": PASSWORD_RESET_SUBJECT,
                "textContent": (
                    "Pediste cambiar tu contraseña de Discordia.\n\n"
                    f"Abrí este enlace para elegir una nueva (vale una hora y se usa "
                    f"una sola vez):\n{link}\n\n"
                    "Si no lo pediste vos, ignorá este mensaje: tu contraseña sigue igual."
                ),
                "htmlContent": (
                    "<p>Pediste cambiar tu contraseña de Discordia.</p>"
                    f'<p><a href="{safe_link}">Elegir una contraseña nueva</a></p>'
                    "<p>El enlace vale una hora y se usa una sola vez.</p>"
                    "<p>Si no lo pediste vos, ignorá este mensaje: tu contraseña "
                    "sigue igual.</p>"
                ),
            },
            timeout=BREVO_TIMEOUT_SECONDS,
        )
        response.raise_for_status()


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
    if provider == "brevo":
        if not settings.EMAIL_API_KEY or not settings.EMAIL_FROM:
            raise RuntimeError(
                "EMAIL_PROVIDER=brevo necesita EMAIL_API_KEY y EMAIL_FROM."
            )
        return BrevoEmailSender(settings.EMAIL_API_KEY, settings.EMAIL_FROM)
    raise RuntimeError(f"EMAIL_PROVIDER desconocido: {settings.EMAIL_PROVIDER!r}")
