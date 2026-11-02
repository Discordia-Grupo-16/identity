"""use timestamptz in users and user_sessions

Revision ID: a7c1e5d93b20
Revises: fce9c4964707
Create Date: 2026-10-29 10:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a7c1e5d93b20"
down_revision: str | Sequence[str] | None = "fce9c4964707"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# (table, column, nullable): the date columns created as TIMESTAMP without time zone.
COLUMNS = [
    ("users", "created_at", False),
    ("user_sessions", "expires_at", False),
    ("user_sessions", "created_at", False),
    ("user_sessions", "revoked_at", True),
]


def upgrade() -> None:
    """Upgrade schema.

    The existing values were always written as UTC, so they are read as UTC.
    """
    for table, column, nullable in COLUMNS:
        op.alter_column(
            table,
            column,
            existing_type=sa.DateTime(),
            type_=sa.DateTime(timezone=True),
            existing_nullable=nullable,
            postgresql_using=f"{column} AT TIME ZONE 'UTC'",
        )


def downgrade() -> None:
    """Downgrade schema."""
    for table, column, nullable in COLUMNS:
        op.alter_column(
            table,
            column,
            existing_type=sa.DateTime(timezone=True),
            type_=sa.DateTime(),
            existing_nullable=nullable,
            postgresql_using=f"{column} AT TIME ZONE 'UTC'",
        )
