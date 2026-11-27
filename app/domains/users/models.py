import uuid
from datetime import datetime, timezone

from sqlmodel import Field, SQLModel


class User(SQLModel, table=True):
    __tablename__ = "users"

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    email: str = Field(unique=True, index=True, nullable=False)
    name: str = Field(max_length=80, nullable=False)
    # NULL for an account created with Google (SCRUM-21): it cannot log in with a password.
    hashed_password: str | None = Field(default=None, nullable=True)
    role: str = Field(default="user", nullable=False)
    avatar_url: str | None = Field(default=None, nullable=True)
    bio: str | None = Field(default=None, max_length=300, nullable=True)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    # SCRUM-85: NULL means active. SCRUM-81 sets it on suspension and SCRUM-82 clears it.
    suspended_at: datetime | None = Field(default=None, nullable=True)
