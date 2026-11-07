import secrets
import uuid
from datetime import datetime, timezone

import pyotp
from fastapi import status

from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.error import ProblemException
from app.core.security import get_password_hash
from app.domains.mfa.models import UserMfa
from app.domains.mfa.repositories import MfaRepository
from app.domains.mfa.schemas import MfaRecoveryCodes, MfaSetup
from app.domains.users.repositories import UserRepository

ISSUER = "Discordia"
RECOVERY_CODE_COUNT = 10
# No 0/o, 1/l/i: the codes get read off a screen and typed by hand.
RECOVERY_CODE_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
RECOVERY_CODE_GROUP_LENGTH = 4
# One step of tolerance either side, for a phone clock that runs a little off.
TOTP_VALID_WINDOW = 1


def generate_recovery_code() -> str:
    """A code like `k3m9-x7pq`."""
    groups = [
        "".join(
            secrets.choice(RECOVERY_CODE_ALPHABET)
            for _ in range(RECOVERY_CODE_GROUP_LENGTH)
        )
        for _ in range(2)
    ]
    return "-".join(groups)


def verify_totp(secret: str, code: str) -> bool:
    return pyotp.TOTP(secret).verify(code, valid_window=TOTP_VALID_WINDOW)


def _conflict(detail: str) -> ProblemException:
    return ProblemException(
        status_code=status.HTTP_409_CONFLICT, title="Conflicto", detail=detail
    )


class MfaService:
    def __init__(self, repository: MfaRepository, user_repository: UserRepository):
        self.repository = repository
        self.user_repository = user_repository

    def setup(self, user_id: uuid.UUID) -> MfaSetup:
        """CA1, first half: a fresh seed, stored encrypted and still inactive.

        Calling it again replaces the pending seed. Once 2FA is active it is a 409:
        the account has to disable it first.
        """
        user = self.user_repository.get_by_id(user_id)
        if user is None:
            raise ProblemException(
                status_code=status.HTTP_404_NOT_FOUND,
                title="Usuario no encontrado",
                detail="El usuario no existe.",
            )
        current = self.repository.get(user_id)
        if current is not None and current.enabled_at is not None:
            raise _conflict("La autenticación de dos factores ya está activada.")
        secret = pyotp.random_base32()
        self.repository.save_pending(user_id, encrypt_secret(secret))
        uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=ISSUER)
        return MfaSetup(secret=secret, otpauthUri=uri)

    def enable(self, user_id: uuid.UUID, code: str) -> MfaRecoveryCodes:
        """CA1, second half: check the first code, turn 2FA on, show the recovery codes once."""
        mfa = self._pending(user_id)
        if not verify_totp(decrypt_secret(mfa.secret_encrypted), code):
            raise ProblemException(
                status_code=status.HTTP_400_BAD_REQUEST,
                title="Código no válido",
                detail="El código no es válido.",
            )
        codes = [generate_recovery_code() for _ in range(RECOVERY_CODE_COUNT)]
        self.repository.enable(
            mfa,
            [get_password_hash(code) for code in codes],
            datetime.now(timezone.utc),
        )
        return MfaRecoveryCodes(recoveryCodes=codes)

    def _pending(self, user_id: uuid.UUID) -> UserMfa:
        mfa = self.repository.get(user_id)
        if mfa is None:
            # The contract answers 400 here; 409 is only for "already active".
            raise ProblemException(
                status_code=status.HTTP_400_BAD_REQUEST,
                title="Activación no iniciada",
                detail="Primero iniciá la configuración de la autenticación de dos factores.",
            )
        if mfa.enabled_at is not None:
            raise _conflict("La autenticación de dos factores ya está activada.")
        return mfa
