import uuid
from datetime import datetime

from pydantic import BaseModel

from app.domains.incidents.models import IncidentType


class CreateIncidentRequest(BaseModel):
    title: str
    description: str
    affected_services: list[str]
    type: IncidentType


class IncidentResponse(CreateIncidentRequest):
    id: uuid.UUID
    created_at: datetime
    resolved: bool
    resolved_at: datetime | None


class PaginationMeta(BaseModel):
    limit: int
    offset: int
    total: int


class ListIncidentsResponse(BaseModel):
    data: list[IncidentResponse]
    meta: PaginationMeta


class IncidentResponseWrapper(BaseModel):
    data: IncidentResponse
