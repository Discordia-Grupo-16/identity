import uuid
from datetime import datetime

from sqlalchemy import func, or_
from sqlmodel import Session, col, select, update

from app.domains.admin.schemas import UserStatus
from app.domains.sessions.models import UserSession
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

    def get_by_id(self, user_id: uuid.UUID) -> User | None:
        return self.session.get(User, user_id)

    def suspend(self, user_id: uuid.UUID, now: datetime) -> list[str] | None:
        """Mark the account suspended and revoke its live sessions in ONE transaction.

        Returns the access-token jtis of the sessions it revoked, or None if the
        account was already suspended or does not exist (0 rows updated). The conditional UPDATE
        makes Postgres lock the row, so of two concurrent calls only one wins.
        """
        result = self.session.exec(
            update(User)
            .where(col(User.id) == user_id, col(User.suspended_at).is_(None))
            .values(suspended_at=now)
        )
        if result.rowcount == 0:
            self.session.rollback()
            return None

        sessions = self.session.exec(
            select(UserSession).where(
                col(UserSession.user_id) == user_id,
                col(UserSession.is_revoked).is_(False),
            )
        ).all()
        # Collect before the commit: it expires every loaded attribute.
        jtis = [s.access_token_jti for s in sessions]
        for user_session in sessions:
            user_session.is_revoked = True
            user_session.revoked_at = now
            self.session.add(user_session)

        self.session.commit()
        return jtis

    def reactivate(self, user_id: uuid.UUID) -> bool:
        """Clear the suspension. False if the account is active or does not exist.

        Same conditional UPDATE as suspend (E4): of two concurrent calls only one
        updates the row. Sessions are not touched: they stay revoked.
        """
        result = self.session.exec(
            update(User)
            .where(col(User.id) == user_id, col(User.suspended_at).is_not(None))
            .values(suspended_at=None)
        )
        if result.rowcount == 0:
            self.session.rollback()
            return False

        self.session.commit()
        return True
