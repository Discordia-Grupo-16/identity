import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from app.integrations import email as email_module
from app.integrations.email import (
    BREVO_SEND_URL,
    BrevoEmailSender,
    ConsoleEmailSender,
    get_email_sender,
)


def use_settings(monkeypatch: pytest.MonkeyPatch, **values) -> None:
    settings = SimpleNamespace(
        **{"ENVIRONMENT": "development", "EMAIL_PROVIDER": "console", **values}
    )
    monkeypatch.setattr(email_module, "get_settings", lambda: settings)


def test_console_sender_prints_the_link(capsys: pytest.CaptureFixture[str]) -> None:
    ConsoleEmailSender().send_password_reset("ana@example.com", "http://x/r#token=abc")

    out = capsys.readouterr().out
    assert "ana@example.com" in out
    assert "http://x/r#token=abc" in out


@pytest.mark.parametrize("environment", ["development", "test"])
def test_console_sender_is_allowed_locally(
    monkeypatch: pytest.MonkeyPatch, environment: str
) -> None:
    use_settings(monkeypatch, ENVIRONMENT=environment)

    assert isinstance(get_email_sender(), ConsoleEmailSender)


@pytest.mark.parametrize("environment", ["production", "produccion", "staging"])
def test_console_sender_is_refused_outside_local(
    monkeypatch: pytest.MonkeyPatch, environment: str
) -> None:
    use_settings(monkeypatch, ENVIRONMENT=environment)

    with pytest.raises(RuntimeError, match="EMAIL_PROVIDER=console"):
        get_email_sender()


def test_unknown_provider_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    use_settings(monkeypatch, EMAIL_PROVIDER="carrier-pigeon")

    with pytest.raises(RuntimeError, match="desconocido"):
        get_email_sender()


def test_service_does_not_start_in_production_with_the_console_sender(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.main import app

    use_settings(monkeypatch, ENVIRONMENT="production")

    with pytest.raises(RuntimeError, match="EMAIL_PROVIDER=console"):
        with TestClient(app):
            pass


# --- Brevo ---


def brevo_sender(handler) -> BrevoEmailSender:
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return BrevoEmailSender("secret-key", "noreply@discordia.dev", client=client)


def test_brevo_sender_posts_the_email_with_the_link() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json={"messageId": "<1@brevo>"})

    brevo_sender(handler).send_password_reset(
        "ana@example.com", "https://app.dev/reset-password#token=abc_DEF-123"
    )

    (request,) = seen
    assert str(request.url) == BREVO_SEND_URL
    assert request.method == "POST"
    assert request.headers["api-key"] == "secret-key"
    body = json.loads(request.content)
    assert body["sender"] == {"name": "Discordia", "email": "noreply@discordia.dev"}
    assert body["to"] == [{"email": "ana@example.com"}]
    assert body["subject"] == "Recuperá tu contraseña de Discordia"
    assert "https://app.dev/reset-password#token=abc_DEF-123" in body["textContent"]
    assert (
        'href="https://app.dev/reset-password#token=abc_DEF-123"' in body["htmlContent"]
    )


def test_brevo_sender_escapes_the_link_in_the_html() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201)

    brevo_sender(handler).send_password_reset("a@b.com", 'http://x/"><script>#token=t')

    html_body = json.loads(seen[0].content)["htmlContent"]
    assert "<script>" not in html_body
    assert "&quot;&gt;&lt;script&gt;" in html_body


def test_brevo_sender_raises_when_the_provider_refuses() -> None:
    sender = brevo_sender(
        lambda request: httpx.Response(401, json={"code": "unauthorized"})
    )

    with pytest.raises(httpx.HTTPStatusError):
        sender.send_password_reset("a@b.com", "http://x#token=t")


def test_brevo_is_built_from_the_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    use_settings(
        monkeypatch,
        ENVIRONMENT="production",
        EMAIL_PROVIDER="Brevo",
        EMAIL_API_KEY="k",
        EMAIL_FROM="noreply@discordia.dev",
    )

    sender = get_email_sender()

    assert isinstance(sender, BrevoEmailSender)
    assert (sender.api_key, sender.from_email) == ("k", "noreply@discordia.dev")


@pytest.mark.parametrize(
    "values",
    [
        {"EMAIL_API_KEY": "", "EMAIL_FROM": "a@b.com"},
        {"EMAIL_API_KEY": "k", "EMAIL_FROM": ""},
    ],
)
def test_brevo_needs_its_key_and_sender(
    monkeypatch: pytest.MonkeyPatch, values: dict[str, str]
) -> None:
    use_settings(monkeypatch, EMAIL_PROVIDER="brevo", **values)

    with pytest.raises(RuntimeError, match="EMAIL_API_KEY y EMAIL_FROM"):
        get_email_sender()
