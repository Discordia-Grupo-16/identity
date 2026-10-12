from datetime import datetime, timezone

from app.domains.admin.services import user_status
from app.domains.users.models import User


def test_user_status_derives_from_suspended_at():
    active = User(email="a@example.com", name="A", hashed_password="x")
    suspended = User(
        email="b@example.com",
        name="B",
        hashed_password="x",
        suspended_at=datetime.now(timezone.utc),
    )

    assert user_status(active) == "active"
    assert user_status(suspended) == "suspended"
