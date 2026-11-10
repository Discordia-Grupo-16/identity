import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import get_settings

password_hash = PasswordHash((Argon2Hasher(),))


def get_password_hash(password: str) -> str:
    """Hash a plaintext password using Argon2."""
    return password_hash.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2 hash."""
    return password_hash.verify(plain_password, hashed_password)


def validate_password_strength(password: str) -> str:
    """Return the password if it meets the account rules, else raise ValueError."""
    if (
        len(password) < 8
        or not re.search(r"[A-Z]", password)
        or not re.search(r"[a-z]", password)
        or not re.search(r"\d", password)
    ):
        raise ValueError(
            "La contraseña debe tener al menos 8 caracteres, e incluir al menos una letra mayúscula, una minúscula y un número."
        )
    return password


def hash_token(token: str) -> str:
    """Hash a token using SHA-256 for secure database storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_access_token(
    user_id: uuid.UUID | str,
    role: str,
    expires_delta: timedelta | None = None,
    jti: str | None = None,
) -> tuple[str, int]:
    """
    Create a signed JWT access token matching the JwtClaims contract:
      - sub: user_id
      - role: user.role
      - jti: unique token identifier (JWT ID)
      - iat: issuance timestamp
      - exp: expiration timestamp

    Returns:
      (access_token_str, expires_in_seconds)
    """
    settings = get_settings()
    if expires_delta is not None:
        expire = datetime.now(timezone.utc) + expires_delta
        expires_in = int(expires_delta.total_seconds())
    else:
        expires_in = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
        expire = datetime.now(timezone.utc) + timedelta(seconds=expires_in)

    now = int(datetime.now(timezone.utc).timestamp())
    exp = int(expire.timestamp())
    token_jti = jti or str(uuid.uuid4())

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "role": role,
        "jti": token_jti,
        "iat": now,
        "exp": exp,
    }
    token = jwt.encode(
        payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM
    )
    return token, expires_in


def decode_token(token: str) -> dict[str, Any] | None:
    """Decode and validate a signed JWT token."""
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
        return payload
    except jwt.PyJWTError:
        return None


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Decode and validate a JWT access token (alias for decode_token)."""
    return decode_token(token)


def create_refresh_token(
    user_id: uuid.UUID | str,
    jti: str | None = None,
) -> str:
    """Generate a signed refresh token with expiration and jti."""
    settings = get_settings()
    now = int(datetime.now(timezone.utc).timestamp())
    exp = int(
        (
            datetime.now(timezone.utc)
            + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        ).timestamp()
    )
    token_jti = jti or str(uuid.uuid4())

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "token_type": "refresh",
        "jti": token_jti,
        "iat": now,
        "exp": exp,
    }
    return jwt.encode(
        payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM
    )
