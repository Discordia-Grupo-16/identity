from sqlalchemy import func, or_
from sqlmodel import Session, col, select

from app.domains.admin.schemas import UserStatus
from app.domains.users.models import User


def escape_like(term: str) -> str:
    """Escape LIKE wildcards so the user input is matched literally (backslash first)."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class AdminUserRepository:
    def __init__(self, session: Session):
        self.session = session

    def list_users(
        self,
        *,
        search: str | None,
        status: UserStatus | None,
        limit: int,
        offset: int,
    ) -> tuple[list[User], int]:
        filters = []
        if search:
            pattern = f"%{escape_like(search)}%"
            filters.append(
                or_(
                    col(User.email).ilike(pattern, escape="\\"),
                    col(User.name).ilike(pattern, escape="\\"),
                )
            )
        if status == "suspended":
            filters.append(col(User.suspended_at).is_not(None))
        elif status == "active":
            filters.append(col(User.suspended_at).is_(None))

        total = self.session.exec(
            select(func.count()).select_from(User).where(*filters)
        ).one()
        users = self.session.exec(
            select(User)
            .where(*filters)
            .order_by(col(User.created_at).desc(), col(User.id).desc())
            .offset(offset)
            .limit(limit)
        ).all()
        return list(users), total
