from fastapi.testclient import TestClient

from app.core.database import get_session
from app.main import app


def test_livez_returns_200_ok(client: TestClient) -> None:
    """Verify that /livez returns 200 without database dependency."""
    response = client.get("/livez")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_readyz_returns_200_when_database_is_connected(
    client: TestClient,
) -> None:
    """Verify that /readyz returns 200 when PostgreSQL is available."""
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "connected"}


def test_readyz_returns_503_when_database_is_unavailable(
    client: TestClient,
) -> None:
    """Verify that /readyz returns 503 when database connection fails."""

    class BrokenSession:
        def exec(self, query):
            raise ConnectionError("DB connection error")

    def broken_session_override():
        yield BrokenSession()

    app.dependency_overrides[get_session] = broken_session_override
    try:
        response = client.get("/readyz")
        assert response.status_code == 503
        assert response.json()["detail"] == "Database connection is unavailable"
    finally:
        app.dependency_overrides.clear()
