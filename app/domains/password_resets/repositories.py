import uuid
from datetime import datetime

from sqlmodel import Session, col, select, update

from app.domains.password_resets.models import PasswordResetToken
from app.domains.sessions.repositories import SessionRepository
from app.domains.users.models import User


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

    def is_usable(self, token_hash: str, now: datetime) -> bool:
        """True if the token exists, is unused and has not expired."""
        statement = select(PasswordResetToken.id).where(
            col(PasswordResetToken.token_hash) == token_hash,
            col(PasswordResetToken.used_at).is_(None),
            col(PasswordResetToken.expires_at) > now,
        )
        return self.session.exec(statement).first() is not None

    def reset_password(
        self, token_hash: str, new_password_hash: str, now: datetime
    ) -> list[str] | None:
        """Spend the token, save the new password and revoke every session, in ONE commit.

        The conditional UPDATE locks the token row, so of two concurrent confirms
        only one gets the user id. Returns the access-token jtis of the revoked
        sessions (for the Redis denylist), or None if the token is unknown, used
        or expired; nothing is written in that case.
        """
        spent = self.session.exec(
            update(PasswordResetToken)
            .where(
                col(PasswordResetToken.token_hash) == token_hash,
                col(PasswordResetToken.used_at).is_(None),
                col(PasswordResetToken.expires_at) > now,
            )
            .values(used_at=now)
            .returning(col(PasswordResetToken.user_id))
        ).first()
        if spent is None:
            self.session.rollback()
            return None
        user_id: uuid.UUID = spent[0]

        # Any other link the account still had is now meaningless.
        self.session.exec(
            update(PasswordResetToken)
            .where(
                col(PasswordResetToken.user_id) == user_id,
                col(PasswordResetToken.used_at).is_(None),
            )
            .values(used_at=now)
        )
        self.session.exec(
            update(User)
            .where(col(User.id) == user_id)
            .values(hashed_password=new_password_hash)
        )
        jtis = SessionRepository(self.session).revoke_all_for_user(user_id, now)
        self.session.commit()
        return jtis
