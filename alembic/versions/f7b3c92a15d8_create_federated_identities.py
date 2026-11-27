"""create federated_identities and let users have no password

Revision ID: f7b3c92a15d8
Revises: d5e2a8b61f03
Create Date: 2026-11-10 22:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "f7b3c92a15d8"
down_revision: str | Sequence[str] | None = "d5e2a8b61f03"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "federated_identities",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.String(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("provider", "subject"),
    )
    op.create_index(
        op.f("ix_federated_identities_user_id"),
        "federated_identities",
        ["user_id"],
        unique=False,
    )
    # An account created with Google has no password.
    op.alter_column(
        "users", "hashed_password", existing_type=sa.String(), nullable=True
    )


def downgrade() -> None:
    """Downgrade schema.

    Fails if an account without a password exists: giving it a made-up one would
    hand out a login nobody chose, and deleting it would lose the user.
    """
    op.alter_column(
        "users", "hashed_password", existing_type=sa.String(), nullable=False
    )
    op.drop_index(
        op.f("ix_federated_identities_user_id"), table_name="federated_identities"
    )
    op.drop_table("federated_identities")
