"""staff user

Revision ID: fce9c4964707
Revises: 4a3cea7125ee
Create Date: 2026-10-23 05:13:08.849863

"""
import uuid
from datetime import datetime, timezone
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.core.security import get_password_hash


# revision identifiers, used by Alembic.
revision: str = 'fce9c4964707'
down_revision: Union[str, Sequence[str], None] = '4a3cea7125ee'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Platform staff account for the backoffice, seeded so every environment has one
# without running the staff command inside the container.
STAFF_EMAIL = "staff@discordia.dev"
STAFF_NAME = "Staff"
STAFF_PASSWORD = "Staff1234!"


def upgrade() -> None:
    """Create the staff user, or promote it if the email is already registered."""
    op.get_bind().execute(
        sa.text(
            """
            INSERT INTO users (id, email, name, hashed_password, role, created_at)
            VALUES (:id, :email, :name, :hashed_password, 'staff', :created_at)
            ON CONFLICT (email) DO UPDATE SET role = 'staff'
            """
        ),
        {
            "id": uuid.uuid4(),
            "email": STAFF_EMAIL,
            "name": STAFF_NAME,
            # Same Argon2 hasher as register, so login verifies it like any other user.
            "hashed_password": get_password_hash(STAFF_PASSWORD),
            # created_at is a timestamp without time zone: store UTC explicitly.
            "created_at": datetime.now(timezone.utc).replace(tzinfo=None),
        },
    )


def downgrade() -> None:
    """No-op: if the email already existed, deleting it would remove a real user."""