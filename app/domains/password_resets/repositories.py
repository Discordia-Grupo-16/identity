import uuid
from datetime import datetime

from sqlmodel import Session, col, select, update

from app.domains.password_resets.models import PasswordResetToken


class PasswordResetRepository:
    def __init__(self, session: Session):
        self.session = session

    def issue(
        self, user_id: uuid.UUID, token_hash: str, expires_at: datetime, now: datetime
    ) -> PasswordResetToken:
        """Invalidate the account's unused tokens and store the new one, in ONE commit."""
        self.session.exec(
            update(PasswordResetToken)
            .where(
                col(PasswordResetToken.user_id) == user_id,
                col(PasswordResetToken.used_at).is_(None),
            )
            .values(used_at=now)
        )
        token = PasswordResetToken(
            user_id=user_id, token_hash=token_hash, expires_at=expires_at
        )
        self.session.add(token)
        self.session.commit()
        self.session.refresh(token)
        return token

    def get_by_hash(self, token_hash: str) -> PasswordResetToken | None:
        statement = select(PasswordResetToken).where(
            PasswordResetToken.token_hash == token_hash
        )
        return self.session.exec(statement).first()
