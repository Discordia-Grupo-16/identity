import uuid
from datetime import datetime, timezone

from sqlmodel import Field, SQLModel


class UserSession(SQLModel, table=True):
    __tablename__ = "user_sessions"

    id: uuid.UUID = Field(default_factory=uuid.uuid4, primary_key=True)
    user_id: uuid.UUID = Field(
        foreign_key="users.id",
        index=True,
        nullable=False,
        ondelete="CASCADE",
    )
    access_token_jti: str = Field(index=True, nullable=False)
    refresh_token_hash: str = Field(index=True, nullable=False)
    is_revoked: bool = Field(default=False, nullable=False)
    expires_at: datetime = Field(nullable=False)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    revoked_at: datetime | None = Field(default=None, nullable=True)
