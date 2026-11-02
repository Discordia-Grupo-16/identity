from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.integrations import email as email_module
from app.integrations.email import ConsoleEmailSender, get_email_sender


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
