import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.domains.incidents.models import IncidentType

IncidentServiceName = Literal["identity", "community", "chat", "api-gateway"]


class CreateIncidentRequest(BaseModel):
    title: str = Field(min_length=1, max_length=50)
    description: str = Field(min_length=1, max_length=240)
    affected_services: list[IncidentServiceName]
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
