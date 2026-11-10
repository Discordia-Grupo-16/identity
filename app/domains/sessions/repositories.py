import uuid
from datetime import datetime, timezone

from sqlmodel import Session, col, select

from app.domains.sessions.models import UserSession


class SessionRepository:
    def __init__(self, session: Session):
        self.session = session

    def create(self, user_session: UserSession) -> UserSession:
        self.session.add(user_session)
        self.session.commit()
        self.session.refresh(user_session)
        return user_session

    def update(self, user_session: UserSession) -> UserSession:
        self.session.add(user_session)
        self.session.commit()
        self.session.refresh(user_session)
        return user_session

    def get_by_id(self, session_id: uuid.UUID) -> UserSession | None:
        return self.session.get(UserSession, session_id)

    def get_by_refresh_token_hash(self, token_hash: str) -> UserSession | None:
        statement = select(UserSession).where(
            UserSession.refresh_token_hash == token_hash
        )
        return self.session.exec(statement).first()

    def get_by_access_token_jti(self, jti: str) -> UserSession | None:
        statement = select(UserSession).where(UserSession.access_token_jti == jti)
        return self.session.exec(statement).first()

    def revoke(self, user_session: UserSession) -> UserSession:
        user_session.is_revoked = True
        user_session.revoked_at = datetime.now(timezone.utc)
        self.session.add(user_session)
        self.session.commit()
        self.session.refresh(user_session)
        return user_session

    def revoke_all_for_user(self, user_id: uuid.UUID, now: datetime) -> list[str]:
        """Mark every live session of the user revoked, WITHOUT committing.

        The caller commits, so the revocation shares a transaction with whatever
        else it changes (suspension, password reset). Returns the access-token jtis
        of the sessions it revoked, for the Redis denylist.
        """
        sessions = self.session.exec(
            select(UserSession).where(
                col(UserSession.user_id) == user_id,
                col(UserSession.is_revoked).is_(False),
            )
        ).all()
        # Collect before the caller's commit: it expires every loaded attribute.
        jtis = [s.access_token_jti for s in sessions]
        for user_session in sessions:
            user_session.is_revoked = True
            user_session.revoked_at = now
            self.session.add(user_session)
        return jtis
