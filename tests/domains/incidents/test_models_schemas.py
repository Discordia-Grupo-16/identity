import uuid
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.domains.incidents.models import Incident, IncidentType
from app.domains.incidents.schemas import (
    CreateIncidentRequest,
    IncidentResponse,
    IncidentResponseWrapper,
    ListIncidentsResponse,
    PaginationMeta,
)
from tests.domains.incidents.factories import make_request


def test_incident_model_defaults():
    incident = Incident(title="Title", description="Description")
    assert incident.id is not None
    assert incident.affected_services == []
    assert incident.type == IncidentType.MAINTENANCE
    assert incident.resolved is False
    assert incident.created_at.tzinfo is not None
    assert incident.created_by is None
    assert incident.resolved_at is None


@pytest.mark.parametrize("incident_type", list(IncidentType))
def test_create_request_accepts_each_incident_type(incident_type: IncidentType):
    assert make_request(type=incident_type).type is incident_type


@pytest.mark.parametrize("field", ["title", "description", "affected_services", "type"])
def test_create_request_requires_all_fields(field: str):
    payload = {
        "title": "Title",
        "description": "Description",
        "affected_services": [],
        "type": "info",
    }
    del payload[field]
    with pytest.raises(ValidationError):
        CreateIncidentRequest(**payload)


def test_create_request_rejects_unknown_type():
    with pytest.raises(ValidationError):
        make_request(type="unknown")


def test_response_schemas_validate_nested_data():
    incident = IncidentResponse(
        **make_request().model_dump(),
        id=uuid.uuid4(),
        created_at=datetime.now(timezone.utc),
        resolved=False,
        resolved_at=None,
    )
    wrapped = IncidentResponseWrapper(data=incident)
    listed = ListIncidentsResponse(
        data=[incident], meta=PaginationMeta(limit=10, offset=2, total=1)
    )
    assert wrapped.data.id == incident.id
    assert listed.meta.total == 1
