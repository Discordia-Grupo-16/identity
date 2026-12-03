import uuid
from unittest.mock import Mock

import pytest

from app.core import ProblemException
from app.domains.incidents.models import Incident, IncidentType
from app.domains.incidents.schemas import IncidentResponse, PaginationMeta
from app.domains.incidents.services import IncidentService
from tests.domains.incidents.factories import make_request


@pytest.fixture
def publisher():
    return Mock()


@pytest.fixture
def repository():
    return Mock()


@pytest.fixture
def service(repository, publisher):
    return IncidentService(repository, publisher)


def test_service_creates_and_publishes_incident(service, repository, publisher):
    user_id, correlation_id = uuid.uuid4(), "corr-123"
    saved = Incident(title="API latency", description="Slow", type=IncidentType.OUTAGE)
    repository.create_incident.return_value = saved
    result = service.create_incident(make_request(), user_id, correlation_id)
    created = repository.create_incident.call_args.args[0]
    assert isinstance(result, IncidentResponse)
    assert result.title == saved.title
    assert result.id == saved.id
    assert created.created_by == user_id
    assert created.affected_services == ["identity", "community"]
    publisher.publish.assert_called_once_with(
        event_type="identity.incident.created",
        data={"incident_id": saved.id},
        correlation_id=correlation_id,
    )


def test_service_create_allows_missing_correlation_id(service, repository, publisher):
    saved = Incident(title="Title", description="Description")
    repository.create_incident.return_value = saved
    service.create_incident(make_request(), uuid.uuid4(), None)
    assert publisher.publish.call_args.kwargs["correlation_id"] is None


def test_service_resolves_incident_and_publishes(service, repository, publisher):
    incident = Incident(title="Title", description="Description")
    repository.get_incident.return_value = incident
    repository.update_incident.side_effect = lambda value: value
    result = service.resolve_incident(incident.id, "corr")
    assert isinstance(result, IncidentResponse)
    assert result.id == incident.id
    assert incident.resolved is True
    assert incident.resolved_at.tzinfo is not None
    repository.update_incident.assert_called_once_with(incident)
    publisher.publish.assert_called_once_with(
        event_type="identity.incident.resolved",
        data={"incident_id": incident.id},
        correlation_id="corr",
    )


def test_service_resolving_already_resolved_incident_is_idempotent(
    service, repository, publisher
):
    resolved_at = Incident(title="Title", description="Description").created_at
    incident = Incident(
        title="Title",
        description="Description",
        resolved=True,
        resolved_at=resolved_at,
    )
    repository.get_incident.return_value = incident

    result = service.resolve_incident(incident.id, "corr")

    assert result.resolved is True
    assert result.resolved_at == resolved_at
    repository.update_incident.assert_not_called()
    publisher.publish.assert_not_called()


def test_service_resolve_unknown_incident_raises_not_found(
    service, repository, publisher
):
    repository.get_incident.return_value = None
    with pytest.raises(ProblemException) as error:
        service.resolve_incident(uuid.uuid4(), None)
    assert error.value.status_code == 404
    assert error.value.title == "Incidente no encontrado"
    repository.update_incident.assert_not_called()
    publisher.publish.assert_not_called()


@pytest.mark.parametrize("admin, expected_resolved", [(True, None), (False, False)])
def test_service_list_uses_visibility_filter_and_pagination(
    service, repository, admin, expected_resolved
):
    incidents = [Incident(title="Title", description="Description")]
    repository.list_incidents.return_value = incidents
    repository.count_incidents.return_value = 12
    result, meta = service.list_incidents("corr", admin, 7, 3)
    assert [item.id for item in result] == [item.id for item in incidents]
    assert meta == PaginationMeta(limit=7, offset=3, total=12)
    repository.list_incidents.assert_called_once_with(
        **({} if expected_resolved is None else {"resolved": expected_resolved}),
        limit=7,
        offset=3,
    )
    repository.count_incidents.assert_called_once_with(resolved=expected_resolved)


def test_service_list_empty_has_zero_total(service, repository):
    repository.list_incidents.return_value = []
    repository.count_incidents.return_value = 0
    incidents, meta = service.list_incidents(None, False, 20, 0)
    assert incidents == []
    assert meta.total == 0
