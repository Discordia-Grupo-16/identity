import uuid
from datetime import datetime

from sqlalchemy import update
from sqlmodel import Session, col, delete, func, select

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

    def is_enabled(self, user_id: uuid.UUID) -> bool:
        mfa = self.session.get(UserMfa, user_id)
        return mfa is not None and mfa.enabled_at is not None

    def unused_recovery_codes(self, user_id: uuid.UUID) -> list[MfaRecoveryCode]:
        return list(
            self.session.exec(
                select(MfaRecoveryCode).where(
                    col(MfaRecoveryCode.user_id) == user_id,
                    col(MfaRecoveryCode.used_at).is_(None),
                )
            ).all()
        )

    def count_unused_recovery_codes(self, user_id: uuid.UUID) -> int:
        return int(
            self.session.exec(
                select(func.count())
                .select_from(MfaRecoveryCode)
                .where(
                    col(MfaRecoveryCode.user_id) == user_id,
                    col(MfaRecoveryCode.used_at).is_(None),
                )
            ).one()
        )

    def mark_recovery_code_used(self, code_id: uuid.UUID, now: datetime) -> bool:
        """Spend a code. False if another request got there first (one use only)."""
        result = self.session.execute(
            update(MfaRecoveryCode)
            .where(
                col(MfaRecoveryCode.id) == code_id,
                col(MfaRecoveryCode.used_at).is_(None),
            )
            .values(used_at=now)
        )
        self.session.commit()
        return result.rowcount == 1

    def replace_recovery_codes(
        self, user_id: uuid.UUID, code_hashes: list[str]
    ) -> None:
        """Swap the whole list, used or not, in ONE commit."""
        self.session.exec(
            delete(MfaRecoveryCode).where(col(MfaRecoveryCode.user_id) == user_id)
        )
        for code_hash in code_hashes:
            self.session.add(MfaRecoveryCode(user_id=user_id, code_hash=code_hash))
        self.session.commit()

    def disable(self, user_id: uuid.UUID) -> None:
        """Delete the seed and every recovery code, in ONE commit."""
        self.session.exec(
            delete(MfaRecoveryCode).where(col(MfaRecoveryCode.user_id) == user_id)
        )
        self.session.exec(delete(UserMfa).where(col(UserMfa.user_id) == user_id))
        self.session.commit()
