import uuid
from datetime import datetime, timezone

from sqlmodel import Session, select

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
        statement = select(UserSession).where(
            UserSession.access_token_jti == jti
        )
        return self.session.exec(statement).first()

    def revoke(self, user_session: UserSession) -> UserSession:
        user_session.is_revoked = True
        user_session.revoked_at = datetime.now(timezone.utc)
        self.session.add(user_session)
        self.session.commit()
        self.session.refresh(user_session)
        return user_session
