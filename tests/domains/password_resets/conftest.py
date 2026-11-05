import pytest
from fastapi.testclient import TestClient

from app.integrations.email import get_email_sender
from app.main import app


class FakeEmailSender:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str]] = []
        self.fail = False

    def send_password_reset(self, to: str, link: str) -> None:
        if self.fail:
            raise RuntimeError("provider down")
        self.sent.append((to, link))


# `client` clears dependency_overrides on teardown, so this needs no cleanup.
@pytest.fixture
def sender(client: TestClient) -> FakeEmailSender:
    fake = FakeEmailSender()
    app.dependency_overrides[get_email_sender] = lambda: fake
    return fake
