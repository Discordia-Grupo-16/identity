import hmac
import secrets
import time
import uuid
from datetime import datetime, timezone

import pyotp
from fastapi import status

from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.error import ProblemException
from app.core.security import get_password_hash, verify_password
from app.domains.mfa.models import UserMfa
from app.domains.mfa.repositories import MfaRepository
from app.domains.mfa.schemas import MfaRecoveryCodes, MfaSetup
from app.domains.users.repositories import UserRepository
from app.integrations.redis import AttemptLimiter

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


TOTP_STEP_SECONDS = 30
DISABLE_FAILURES_ACTION = "mfa-disable"
DISABLE_MAX_FAILURES = 5
DISABLE_FAILURES_WINDOW_SECONDS = 15 * 60


def totp_step(secret: str, code: str, now: float | None = None) -> int | None:
    """The 30 s step `code` belongs to (within the tolerated window), or None.

    The step is what the anti-replay stores: pyotp's own `verify` only says yes/no.
    """
    current = int((time.time() if now is None else now) // TOTP_STEP_SECONDS)
    totp = pyotp.TOTP(secret)
    for step in range(current - TOTP_VALID_WINDOW, current + TOTP_VALID_WINDOW + 1):
        if hmac.compare_digest(totp.at(step * TOTP_STEP_SECONDS), code):
            return step
    return None


def verify_totp(secret: str, code: str) -> bool:
    return totp_step(secret, code) is not None


def consume_recovery_code(
    repository: MfaRepository, user_id: uuid.UUID, code: str, now: datetime
) -> bool:
    """Spend the recovery code if it matches an unused one of the user. One use only."""
    for stored in repository.unused_recovery_codes(user_id):
        if verify_password(code, stored.code_hash):
            return repository.mark_recovery_code_used(stored.id, now)
    return False


def _conflict(detail: str) -> ProblemException:
    return ProblemException(
        status_code=status.HTTP_409_CONFLICT, title="Conflicto", detail=detail
    )


def _invalid_code() -> ProblemException:
    return ProblemException(
        status_code=status.HTTP_400_BAD_REQUEST,
        title="Código no válido",
        detail="El código no es válido.",
    )


class MfaService:
    def __init__(
        self,
        repository: MfaRepository,
        user_repository: UserRepository,
        attempt_limiter: AttemptLimiter | None = None,
    ):
        self.repository = repository
        self.user_repository = user_repository
        self.attempt_limiter = attempt_limiter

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
            raise _invalid_code()
        codes = [generate_recovery_code() for _ in range(RECOVERY_CODE_COUNT)]
        self.repository.enable(
            mfa,
            [get_password_hash(code) for code in codes],
            datetime.now(timezone.utc),
        )
        return MfaRecoveryCodes(recoveryCodes=codes)

    def regenerate_recovery_codes(
        self, user_id: uuid.UUID, code: str
    ) -> MfaRecoveryCodes:
        """CA4: a fresh list. Needs a current TOTP code (not a recovery one); the old list stops working."""
        mfa = self._active(user_id)
        if not verify_totp(decrypt_secret(mfa.secret_encrypted), code):
            raise _invalid_code()
        codes = [generate_recovery_code() for _ in range(RECOVERY_CODE_COUNT)]
        self.repository.replace_recovery_codes(
            user_id, [get_password_hash(c) for c in codes]
        )
        return MfaRecoveryCodes(recoveryCodes=codes)

    def disable(self, user_id: uuid.UUID, password: str) -> None:
        """CA5: delete the seed and the recovery codes, after checking the password.

        Wrong passwords are counted per account (5 every 15 minutes): a stolen
        session could otherwise guess the password through this endpoint.
        """
        user = self.user_repository.get_by_id(user_id)
        if user is None:
            raise ProblemException(
                status_code=status.HTTP_404_NOT_FOUND,
                title="Usuario no encontrado",
                detail="El usuario no existe.",
            )
        self._active(user_id)
        identifier = str(user_id)
        if (
            self.attempt_limiter is not None
            and self.attempt_limiter.count(DISABLE_FAILURES_ACTION, identifier)
            >= DISABLE_MAX_FAILURES
        ):
            raise ProblemException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                title="Demasiados intentos",
                detail="Demasiados intentos. Probá de nuevo en unos minutos.",
            )
        if user.hashed_password is None:
            # Created with Google: there is no password to confirm with.
            raise _conflict(
                "Tu cuenta no tiene contraseña. Creá una desde el recupero de contraseña para desactivar el 2FA."
            )
        if not verify_password(password, user.hashed_password):
            if self.attempt_limiter is not None:
                self.attempt_limiter.hit(
                    DISABLE_FAILURES_ACTION,
                    identifier,
                    DISABLE_FAILURES_WINDOW_SECONDS,
                )
            raise ProblemException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                title="Contraseña incorrecta",
                detail="La contraseña es incorrecta.",
            )
        if self.attempt_limiter is not None:
            self.attempt_limiter.reset(DISABLE_FAILURES_ACTION, identifier)
        self.repository.disable(user_id)

    def _active(self, user_id: uuid.UUID) -> UserMfa:
        mfa = self.repository.get(user_id)
        if mfa is None or mfa.enabled_at is None:
            raise _conflict("La autenticación de dos factores no está activada.")
        return mfa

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
