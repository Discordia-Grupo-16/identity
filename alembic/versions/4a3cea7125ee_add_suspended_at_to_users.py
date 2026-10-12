"""add suspended_at to users

Revision ID: 4a3cea7125ee
Revises: bb5479c65ed3
Create Date: 2026-10-11 22:19:25.380084

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '4a3cea7125ee'
down_revision: Union[str, Sequence[str], None] = 'bb5479c65ed3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column("users", sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("users", "suspended_at")
