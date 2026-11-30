import uuid
from datetime import datetime, timezone
from enum import StrEnum

from sqlalchemy import ARRAY, Column, String
from sqlmodel import Field, SQLModel


class IncidentType(StrEnum):
    DEGRADED = "degraded"
    MAINTENANCE = "maintenance"
    OUTAGE = "outage"
    INFO = "info"


class Incident(SQLModel, table=True):
    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    title: str = Field(max_length=50, nullable=False)
    description: str = Field(max_length=240, nullable=False)
    affected_services: list[str] = Field(
        default_factory=list, sa_column=Column(ARRAY(String), nullable=False)
    )
    type: IncidentType = Field(default=IncidentType.MAINTENANCE)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc), nullable=False
    )
    created_by: uuid.UUID | None = Field(default=None, nullable=True)
    resolved: bool = Field(default=False, nullable=False)
    resolved_at: datetime | None = Field(default=None, nullable=True)
