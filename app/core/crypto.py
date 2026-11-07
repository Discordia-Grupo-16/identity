from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings


class CryptoError(Exception):
    """The ciphertext could not be decrypted (wrong key or corrupted data)."""


def _fernet() -> Fernet:
    key = get_settings().MFA_ENCRYPTION_KEY
    if not key:
        raise RuntimeError("MFA_ENCRYPTION_KEY no está configurada")
    try:
        return Fernet(key.encode("utf-8"))
    except ValueError as exc:
        raise RuntimeError("MFA_ENCRYPTION_KEY no es una clave Fernet válida") from exc


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a secret (a TOTP seed) with the Fernet key from the settings."""
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    """Return the secret that `encrypt_secret` produced, or raise CryptoError."""
    try:
        return _fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise CryptoError("No se pudo descifrar el secreto") from exc
