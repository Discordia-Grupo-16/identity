import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.domains.incidents.models import Incident
from app.domains.incidents.router import (
    get_incidents_service,
)
from tests.domains.incidents.factories import make_request

STAFF_HEADERS = {"X-User-Id": str(uuid.uuid4()), "X-User-Role": "staff"}
USER_HEADERS = {"X-User-Id": str(uuid.uuid4())}


def add_incident(
    session: Session, title: str, *, created_at: datetime, resolved: bool = False
) -> Incident:
    incident = Incident(
        title=title,
        description=f"Description for {title}",
        affected_services=["identity"],
        type="degraded",
        created_at=created_at,
        resolved=resolved,
        resolved_at=created_at if resolved else None,
    )
    session.add(incident)
    session.commit()
    session.refresh(incident)
    return incident


def test_get_incidents_service_builds_service(session):
    from app.domains.incidents.repositories import IncidentRepository
    from app.domains.incidents.services import IncidentService

    publisher = Mock()
    service = get_incidents_service(session, publisher)
    assert isinstance(service, IncidentService)
    assert isinstance(service.repository, IncidentRepository)
    assert service.repository.session is session
    assert service.publisher is publisher


def test_create_incident_as_staff_returns_created_resource(client: TestClient):
    response = client.post(
        "/incidents",
        json=make_request().model_dump(mode="json"),
        headers=STAFF_HEADERS,
    )
    assert response.status_code == 201
    body = response.json()["data"]
    assert body["title"] == "API latency"
    assert body["description"] == "Elevated response times"
    assert body["affected_services"] == ["identity", "community"]
    assert body["type"] == "degraded"
    assert body["resolved"] is False
    assert body["resolved_at"] is None
    assert uuid.UUID(body["id"])


@pytest.mark.parametrize("role", [None, "user", "moderator"])
def test_create_incident_requires_staff(client: TestClient, role: str | None):
    headers = {"X-User-Id": str(uuid.uuid4())}
    if role is not None:
        headers["X-User-Role"] = role
    response = client.post(
        "/incidents", json=make_request().model_dump(mode="json"), headers=headers
    )
    assert response.status_code == 403
    assert response.headers["content-type"] == "application/problem+json"


@pytest.mark.parametrize(
    "payload",
    [
        {"description": "Description", "affected_services": [], "type": "info"},
        {"title": "Title", "affected_services": [], "type": "info"},
        {"title": "Title", "description": "Description", "type": "info"},
        {
            "title": "Title",
            "description": "Description",
            "affected_services": [],
            "type": "invalid",
        },
        {
            "title": "Title",
            "description": "Description",
            "affected_services": "api",
            "type": "info",
        },
        {
            "title": "Title",
            "description": "Description",
            "affected_services": ["web"],
            "type": "info",
        },
    ],
)
def test_create_incident_rejects_invalid_body(client: TestClient, payload: dict):
    response = client.post("/incidents", json=payload, headers=STAFF_HEADERS)
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"


@pytest.mark.parametrize(
    "field,length",
    [("title", 51), ("description", 241)],
)
def test_create_incident_rejects_text_over_column_limit(
    client: TestClient, field: str, length: int
):
    payload = make_request().model_dump(mode="json")
    payload[field] = "x" * length
    response = client.post("/incidents", json=payload, headers=STAFF_HEADERS)
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"


def test_create_incident_rejects_invalid_user_id(client: TestClient):
    response = client.post(
        "/incidents",
        json=make_request().model_dump(mode="json"),
        headers={"X-User-Id": "not-a-uuid", "X-User-Role": "staff"},
    )
    assert response.status_code == 401


def test_resolve_incident_as_staff_marks_it_resolved(
    client: TestClient, session: Session
):
    incident = add_incident(
        session, "Database unavailable", created_at=datetime.now(timezone.utc)
    )
    response = client.delete(f"/incidents/{incident.id}", headers=STAFF_HEADERS)
    assert response.status_code == 202
    data = response.json()["data"]
    assert data["id"] == str(incident.id)
    assert data["resolved"] is True
    assert data["resolved_at"] is not None
    session.refresh(incident)
    assert incident.resolved is True


def test_resolve_unknown_incident_returns_404(client: TestClient):
    response = client.delete(f"/incidents/{uuid.uuid4()}", headers=STAFF_HEADERS)
    assert response.status_code == 404
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["title"] == "Incidente no encontrado"


def test_resolve_incident_rejects_invalid_id(client: TestClient):
    response = client.delete("/incidents/not-a-uuid", headers=STAFF_HEADERS)
    assert response.status_code == 422


@pytest.mark.parametrize("role", [None, "user"])
def test_resolve_incident_requires_staff(client: TestClient, role: str | None):
    headers = {"X-User-Id": str(uuid.uuid4())}
    if role is not None:
        headers["X-User-Role"] = role
    response = client.delete(f"/incidents/{uuid.uuid4()}", headers=headers)
    assert response.status_code == 403


def test_list_incidents_returns_only_unresolved_to_users(
    client: TestClient, session: Session
):
    now = datetime.now(timezone.utc)
    opened = add_incident(session, "Open", created_at=now)
    add_incident(
        session, "Resolved", created_at=now - timedelta(seconds=1), resolved=True
    )
    response = client.get("/incidents", headers=USER_HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert [item["id"] for item in body["data"]] == [str(opened.id)]
    assert body["meta"] == {"limit": 20, "offset": 0, "total": 1}


@pytest.mark.parametrize(
    "headers,expected_status",
    [({}, 422), ({"X-User-Id": "not-a-uuid"}, 401)],
)
def test_list_incidents_requires_valid_user_identity(
    client: TestClient, headers: dict, expected_status: int
):
    response = client.get("/incidents", headers=headers)
    assert response.status_code == expected_status


def test_list_incidents_admin_returns_open_and_resolved(
    client: TestClient, session: Session
):
    now = datetime.now(timezone.utc)
    add_incident(session, "Open", created_at=now)
    add_incident(
        session, "Resolved", created_at=now - timedelta(seconds=1), resolved=True
    )
    response = client.get("/incidents/admin", headers=STAFF_HEADERS)
    assert response.status_code == 200
    body = response.json()
    assert len(body["data"]) == 2
    assert [item["resolved"] for item in body["data"]] == [False, True]
    assert body["meta"]["total"] == 2


@pytest.mark.parametrize("role", [None, "user"])
def test_list_incidents_admin_requires_staff(client: TestClient, role: str | None):
    headers = {"X-User-Id": str(uuid.uuid4())}
    if role is not None:
        headers["X-User-Role"] = role
    response = client.get("/incidents/admin", headers=headers)
    assert response.status_code == 403


@pytest.mark.parametrize(
    "path, headers",
    [("/incidents", USER_HEADERS), ("/incidents/admin", STAFF_HEADERS)],
)
def test_list_incidents_honors_limit_and_offset(
    client: TestClient, session: Session, path: str, headers: dict
):
    now = datetime.now(timezone.utc)
    for i in range(5):
        add_incident(
            session,
            f"Incident {i}",
            created_at=now - timedelta(minutes=i),
            resolved=(i == 4),
        )
    response = client.get(path, params={"limit": 2, "offset": 1}, headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert len(body["data"]) == 2
    assert [item["title"] for item in body["data"]] == ["Incident 1", "Incident 2"]
    assert body["meta"] == {
        "limit": 2,
        "offset": 1,
        "total": (4 if path == "/incidents" else 5),
    }


@pytest.mark.parametrize(
    "params",
    [{"limit": 0}, {"limit": 101}, {"offset": -1}, {"limit": "abc"}, {"offset": "abc"}],
)
@pytest.mark.parametrize(
    "path, headers",
    [("/incidents", USER_HEADERS), ("/incidents/admin", STAFF_HEADERS)],
)
def test_list_incidents_rejects_invalid_pagination(
    client: TestClient, params, path, headers
):
    response = client.get(path, params=params, headers=headers)
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
