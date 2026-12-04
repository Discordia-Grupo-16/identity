from dataclasses import dataclass
from typing import Any, Protocol

from google.auth import exceptions as google_exceptions
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token

from app.core.config import get_settings

# Fetching Google's signing keys must not hold a login for the transport's default (2 minutes).
CERTS_TIMEOUT_SECONDS = 5


class InvalidGoogleTokenError(Exception):
    """The ID token is malformed, expired, for another audience or badly signed."""


class GoogleUnavailableError(Exception):
    """Google's keys could not be fetched, or no client id is configured (SCRUM-21 CA3)."""


@dataclass(frozen=True)
class GoogleProfile:
    subject: str
    email: str
    email_verified: bool
    name: str | None


class GoogleTokenVerifier(Protocol):
    def verify(self, token: str) -> GoogleProfile: ...


class GoogleAuthVerifier:
    """Verifies Google ID tokens with `google-auth`: signature, `iss`, `exp` and `aud`."""

    def __init__(self, client_ids: list[str]) -> None:
        self.client_ids = client_ids
        self._transport = google_requests.Request()

    def _request(self, url: str, **kwargs: Any) -> Any:
        kwargs.setdefault("timeout", CERTS_TIMEOUT_SECONDS)
        return self._transport(url, **kwargs)

    def verify(self, token: str) -> GoogleProfile:
        if not self.client_ids:
            # Without an audience any Google token would pass, so refuse to verify at all.
            raise GoogleUnavailableError("GOOGLE_CLIENT_IDS is empty")
        try:
            claims = id_token.verify_oauth2_token(
                token, self._request, audience=self.client_ids
            )
        except google_exceptions.TransportError as exc:
            raise GoogleUnavailableError(str(exc)) from exc
        except ValueError as exc:
            raise InvalidGoogleTokenError(str(exc)) from exc

        subject = claims.get("sub")
        email = claims.get("email")
        if not subject or not email:
            raise InvalidGoogleTokenError("the token has no sub or email")
        return GoogleProfile(
            subject=str(subject),
            email=str(email),
            email_verified=claims.get("email_verified") is True,
            name=claims.get("name"),
        )


def get_google_verifier() -> GoogleTokenVerifier:
    return GoogleAuthVerifier(get_settings().google_client_ids)
