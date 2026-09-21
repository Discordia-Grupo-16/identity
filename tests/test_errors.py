from fastapi import APIRouter
from fastapi.testclient import TestClient

from app.core.error import ProblemException, problem_response_spec
from app.main import app

error_test_router = APIRouter(prefix="/test-errors")


@error_test_router.get("/problem")
def trigger_problem():
    raise ProblemException(
        status_code=403,
        title="Acceso denegado",
        detail="No tienes permisos para realizar esta acción",
    )


@error_test_router.get("/unhandled")
def trigger_unhandled():
    raise RuntimeError("Unexpected failure")


@error_test_router.post("/validation")
def trigger_validation(data: dict[str, int]):
    return data


app.include_router(error_test_router)


def test_problem_exception_returns_problem_json(client: TestClient) -> None:
    """Verify that ProblemException returns an RFC 7807 problem+json response."""
    response = client.get("/test-errors/problem")
    assert response.status_code == 403
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["type"] == "about:blank"
    assert body["title"] == "Acceso denegado"
    assert body["status"] == 403
    assert body["detail"] == "No tienes permisos para realizar esta acción"
    assert body["instance"] == "/test-errors/problem"


def test_404_not_found_returns_problem_json(client: TestClient) -> None:
    """Verify that 404 Not Found returns an RFC 7807 problem+json response."""
    response = client.get("/non-existent-route")
    assert response.status_code == 404
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["type"] == "about:blank"
    assert body["title"] == "No encontrado"
    assert body["status"] == 404
    assert body["detail"] == "El recurso solicitado no fue encontrado."
    assert body["instance"] == "/non-existent-route"


def test_validation_error_returns_problem_json(client: TestClient) -> None:
    """Verify that validation errors return a 422 problem+json response."""
    response = client.post("/test-errors/validation", json={"key": "not_an_int"})
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["type"] == "about:blank"
    assert body["title"] == "Error de validación"
    assert body["status"] == 422
    assert "body -> key" in body["detail"]
    assert body["instance"] == "/test-errors/validation"


def test_unhandled_exception_returns_500_problem_json() -> None:
    """Verify that unhandled exceptions return a 500 problem+json response."""
    with TestClient(app, raise_server_exceptions=False) as unhandled_client:
        response = unhandled_client.get("/test-errors/unhandled")
        assert response.status_code == 500
        assert response.headers["content-type"] == "application/problem+json"
        body = response.json()
        assert body["type"] == "about:blank"
        assert body["title"] == "Error interno del servidor"
        assert body["status"] == 500
        assert (
            body["detail"]
            == "Ocurrió un error inesperado en el servidor. Intente nuevamente más tarde."
        )
        assert body["instance"] == "/test-errors/unhandled"


def test_problem_response_spec() -> None:
    """Verify that problem_response_spec returns OpenAPI structure for problem+json."""
    spec = problem_response_spec("Test description")
    assert spec["description"] == "Test description"
    assert "application/problem+json" in spec["content"]
    schema = spec["content"]["application/problem+json"]["schema"]
    assert schema["title"] == "ErrorResponse"
