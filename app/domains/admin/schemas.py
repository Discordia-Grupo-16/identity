import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

UserStatus = Literal["active", "suspended"]


class AdminUserResponse(BaseModel):
    id: uuid.UUID
    email: str
    name: str
    role: str
    status: UserStatus
    createdAt: datetime


class AdminUserEnvelope(BaseModel):
    data: AdminUserResponse


class PaginationMeta(BaseModel):
    total: int
    limit: int
    offset: int


class AdminUserListResponse(BaseModel):
    data: list[AdminUserResponse]
    meta: PaginationMeta
