import uuid
from datetime import datetime, timezone

from starlette import status

from app.core import ProblemException
from app.domains.incidents.models import Incident
from app.domains.incidents.repositories import IncidentRepository
from app.domains.incidents.schemas import (
    CreateIncidentRequest,
    IncidentResponse,
    PaginationMeta,
)
from app.integrations.events import EventPublisher


def incident_to_incident_response(incident: Incident) -> IncidentResponse:
    return IncidentResponse(
        id=incident.id,
        title=incident.title,
        description=incident.description,
        affected_services=incident.affected_services,
        type=incident.type,
        created_at=incident.created_at,
        resolved=incident.resolved,
        resolved_at=incident.resolved_at,
    )


class IncidentService:
    def __init__(self, repository: IncidentRepository, publisher: EventPublisher):
        self.repository = repository
        self.publisher = publisher

    def create_incident(
        self,
        body: CreateIncidentRequest,
        current_user: uuid.UUID,
        correlation_id: str | None,
    ):
        incident = Incident(
            title=body.title,
            description=body.description,
            affected_services=body.affected_services,
            type=body.type,
            created_by=current_user,
        )
        incident = self.repository.create_incident(incident)
        self.publisher.publish(
            event_type="identity.incident.created",
            data={"incident_id": incident.id},
            correlation_id=correlation_id,
        )
        return incident_to_incident_response(incident)

    def resolve_incident(
        self,
        incident_id: uuid.UUID,
        correlation_id: str | None,
    ):
        incident = self.repository.get_incident(incident_id)
        if not incident:
            raise ProblemException(
                status_code=status.HTTP_404_NOT_FOUND,
                title="Incidente no encontrado",
                detail="El incidente con el ID especificado no fue encontrado",
            )
        if incident.resolved:
            return incident_to_incident_response(incident)
        incident.resolved = True
        incident.resolved_at = datetime.now(timezone.utc)
        incident = self.repository.update_incident(incident)
        self.publisher.publish(
            event_type="identity.incident.resolved",
            data={"incident_id": incident.id},
            correlation_id=correlation_id,
        )
        return incident_to_incident_response(incident)

    def list_incidents(self, correlation_id, admin, limit, offset):
        resolved = None if admin else False
        if admin:
            incidents_list = self.repository.list_incidents(limit=limit, offset=offset)
        else:
            incidents_list = self.repository.list_incidents(
                resolved=resolved, limit=limit, offset=offset
            )
        total = self.repository.count_incidents(resolved=resolved)

        return (
            [incident_to_incident_response(incident) for incident in incidents_list],
            PaginationMeta(limit=limit, offset=offset, total=total),
        )
