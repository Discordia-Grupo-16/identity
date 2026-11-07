import uuid
from datetime import datetime

from sqlmodel import Session, col, delete

from app.domains.mfa.models import MfaRecoveryCode, UserMfa


class MfaRepository:
    def __init__(self, session: Session):
        self.session = session

    def get(self, user_id: uuid.UUID) -> UserMfa | None:
        return self.session.get(UserMfa, user_id)

    def save_pending(self, user_id: uuid.UUID, secret_encrypted: str) -> UserMfa:
        """Store a not-yet-confirmed seed, replacing any previous pending one."""
        mfa = self.session.get(UserMfa, user_id)
        if mfa is None:
            mfa = UserMfa(user_id=user_id, secret_encrypted=secret_encrypted)
        else:
            mfa.secret_encrypted = secret_encrypted
        self.session.add(mfa)
        self.session.commit()
        self.session.refresh(mfa)
        return mfa

    def enable(self, mfa: UserMfa, code_hashes: list[str], now: datetime) -> None:
        """Turn 2FA on and store the recovery code hashes, in ONE commit."""
        mfa.enabled_at = now
        self.session.add(mfa)
        self.session.exec(
            delete(MfaRecoveryCode).where(col(MfaRecoveryCode.user_id) == mfa.user_id)
        )
        for code_hash in code_hashes:
            self.session.add(MfaRecoveryCode(user_id=mfa.user_id, code_hash=code_hash))
        self.session.commit()
