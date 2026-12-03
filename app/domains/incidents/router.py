import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from starlette import status

from app.core import problem_response_spec
from app.core.database import SessionDep
from app.core.dependencies import get_correlation_id, get_current_user, require_staff
from app.domains.incidents.repositories import IncidentRepository
from app.domains.incidents.schemas import (
    CreateIncidentRequest,
    IncidentResponseWrapper,
    ListIncidentsResponse,
)
from app.domains.incidents.services import IncidentService
from app.integrations.events import EventPublisher, get_event_publisher

router = APIRouter(prefix="/incidents", tags=["Incidents"])


def get_incidents_service(
    session: SessionDep,
    publisher: Annotated[EventPublisher, Depends(get_event_publisher)],
) -> IncidentService:
    repository = IncidentRepository(session)
    return IncidentService(repository, publisher)


IncidentServiceDep = Annotated[IncidentService, Depends(get_incidents_service)]
CurrentUserDep = Annotated[uuid.UUID, Depends(get_current_user)]
CorrelationIdDep = Annotated[str | None, Depends(get_correlation_id)]


@router.post(
    "",
    response_model=IncidentResponseWrapper,
    status_code=status.HTTP_201_CREATED,
    summary="Notificar de un nuevo incidente",
    responses={
        status.HTTP_403_FORBIDDEN: problem_response_spec(
            "El usuario autenticado no tiene rol de staff"
        ),
        status.HTTP_422_UNPROCESSABLE_CONTENT: problem_response_spec(
            "Los datos enviados no cumplen el formato valido"
        ),
    },
    dependencies=[Depends(require_staff)],
)
def create_incident(
    body: CreateIncidentRequest,
    service: IncidentServiceDep,
    current_user: CurrentUserDep,
    correlation_id: CorrelationIdDep,
):
    return IncidentResponseWrapper(
        data=service.create_incident(body, current_user, correlation_id)
    )


@router.delete(
    "/{incident_id}",
    response_model=IncidentResponseWrapper,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Marcar un incidente como resuelto",
    responses={
        status.HTTP_403_FORBIDDEN: problem_response_spec(
            "El usuario autenticado no tiene rol de staff"
        ),
        status.HTTP_422_UNPROCESSABLE_CONTENT: problem_response_spec(
            "El ID del incidente no es válido"
        ),
        status.HTTP_404_NOT_FOUND: problem_response_spec(
            "El incidente no fue encontrado"
        ),
    },
    dependencies=[Depends(require_staff)],
)
def resolve_incident(
    incident_id: uuid.UUID,
    service: IncidentServiceDep,
    correlation_id: CorrelationIdDep,
):
    return IncidentResponseWrapper(
        data=service.resolve_incident(incident_id, correlation_id)
    )


@router.get(
    path="/admin",
    response_model=ListIncidentsResponse,
    status_code=status.HTTP_200_OK,
    summary="Listar todos los incidentes que ocurrieron en la plataforma",
    responses={
        status.HTTP_403_FORBIDDEN: problem_response_spec(
            "El usuario autenticado no tiene rol de staff"
        ),
        status.HTTP_422_UNPROCESSABLE_CONTENT: problem_response_spec(
            "Los parámetros de consulta no son validos"
        ),
    },
    dependencies=[Depends(require_staff)],
)
def list_incidents_admin(
    service: IncidentServiceDep,
    correlation_id: CorrelationIdDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    data, meta = service.list_incidents(
        correlation_id=correlation_id, admin=True, limit=limit, offset=offset
    )
    return ListIncidentsResponse(data=data, meta=meta)


@router.get(
    path="",
    response_model=ListIncidentsResponse,
    status_code=status.HTTP_200_OK,
    responses={
        status.HTTP_422_UNPROCESSABLE_CONTENT: problem_response_spec(
            "Los parámetros de consulta no son válidos"
        )
    },
)
def list_incidents(
    service: IncidentServiceDep,
    _current_user: CurrentUserDep,
    correlation_id: CorrelationIdDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    data, meta = service.list_incidents(
        correlation_id=correlation_id, admin=False, limit=limit, offset=offset
    )
    return ListIncidentsResponse(data=data, meta=meta)
