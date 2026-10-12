from app.domains.admin.schemas import UserStatus
from app.domains.users.models import User


def user_status(user: User) -> UserStatus:
    return "suspended" if user.suspended_at is not None else "active"
