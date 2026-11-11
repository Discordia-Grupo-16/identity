from typing import Any

import pytest
from google.auth import exceptions as google_exceptions

from app.integrations import google
from app.integrations.google import (
    GoogleAuthVerifier,
    GoogleUnavailableError,
    InvalidGoogleTokenError,
)


def claims(**overrides: Any) -> dict[str, Any]:
    base = {
        "sub": "1234",
        "email": "ana@example.com",
        "email_verified": True,
        "name": "Ana",
    }
    return {**base, **overrides}


def patch_verify(monkeypatch: pytest.MonkeyPatch, result: Any) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    def fake(
        token: str, request: Any, audience: Any = None, **_: Any
    ) -> dict[str, Any]:
        seen.update(token=token, audience=audience)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(google.id_token, "verify_oauth2_token", fake)
    return seen


def test_a_valid_token_becomes_a_profile_checked_against_every_client_id(
    monkeypatch: pytest.MonkeyPatch,
):
    seen = patch_verify(monkeypatch, claims())

    profile = GoogleAuthVerifier(["web-id", "android-id"]).verify("tok")

    assert (profile.subject, profile.email, profile.email_verified, profile.name) == (
        "1234",
        "ana@example.com",
        True,
        "Ana",
    )
    assert seen == {"token": "tok", "audience": ["web-id", "android-id"]}


@pytest.mark.parametrize("flag", [False, None, "true"])
def test_only_a_real_true_counts_as_a_verified_email(
    monkeypatch: pytest.MonkeyPatch, flag: Any
):
    patch_verify(monkeypatch, claims(email_verified=flag))

    assert GoogleAuthVerifier(["web-id"]).verify("tok").email_verified is False


def test_a_token_that_google_auth_rejects_is_invalid(monkeypatch: pytest.MonkeyPatch):
    patch_verify(monkeypatch, ValueError("Token used too late"))

    with pytest.raises(InvalidGoogleTokenError):
        GoogleAuthVerifier(["web-id"]).verify("tok")


@pytest.mark.parametrize("missing", ["sub", "email"])
def test_a_token_without_sub_or_email_is_invalid(
    monkeypatch: pytest.MonkeyPatch, missing: str
):
    patch_verify(monkeypatch, {k: v for k, v in claims().items() if k != missing})

    with pytest.raises(InvalidGoogleTokenError):
        GoogleAuthVerifier(["web-id"]).verify("tok")


def test_a_transport_failure_means_google_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
):
    patch_verify(monkeypatch, google_exceptions.TransportError("no route"))

    with pytest.raises(GoogleUnavailableError):
        GoogleAuthVerifier(["web-id"]).verify("tok")


def test_without_client_ids_nothing_is_verified(monkeypatch: pytest.MonkeyPatch):
    seen = patch_verify(monkeypatch, claims())

    with pytest.raises(GoogleUnavailableError):
        GoogleAuthVerifier([]).verify("tok")
    assert seen == {}


def test_the_keys_request_gets_a_short_timeout(monkeypatch: pytest.MonkeyPatch):
    verifier = GoogleAuthVerifier(["web-id"])
    calls: list[dict[str, Any]] = []

    def transport(url: str, **kwargs: Any) -> str:
        calls.append(kwargs)
        return "response"

    monkeypatch.setattr(verifier, "_transport", transport)

    assert verifier._request("https://example.com/certs", method="GET") == "response"
    assert calls == [{"method": "GET", "timeout": google.CERTS_TIMEOUT_SECONDS}]


def test_client_ids_come_from_the_comma_separated_setting(
    monkeypatch: pytest.MonkeyPatch,
):
    from app.core.config import get_settings

    monkeypatch.setenv("GOOGLE_CLIENT_IDS", " web-id , android-id ,")
    get_settings.cache_clear()
    try:
        assert get_settings().google_client_ids == ["web-id", "android-id"]
        assert google.get_google_verifier().client_ids == ["web-id", "android-id"]  # type: ignore[attr-defined]
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()
