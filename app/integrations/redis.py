import hashlib
import logging
import secrets
import uuid

import redis

from app.core.config import get_settings

logger = logging.getLogger(__name__)

_redis_pool: redis.ConnectionPool | None = None
_redis_client: redis.Redis | None = None


def get_redis_pool() -> redis.ConnectionPool:
    """Initialize or return the singleton Redis connection pool."""
    global _redis_pool
    if _redis_pool is None:
        settings = get_settings()
        _redis_pool = redis.ConnectionPool(
            host=settings.REDIS_HOST,
            port=settings.REDIS_PORT,
            password=settings.REDIS_PASSWORD or None,
            db=settings.REDIS_DB,
            decode_responses=True,
            max_connections=50,
            socket_connect_timeout=2.0,
            socket_timeout=5.0,
            retry_on_timeout=True,
        )
    return _redis_pool


def get_redis_client() -> redis.Redis:
    """Get Redis client instance using the shared connection pool."""
    global _redis_client
    if _redis_client is None:
        _redis_client = redis.Redis(connection_pool=get_redis_pool())
    return _redis_client


class TokenRevocationStore:
    """Store for managing revoked JWT access tokens in Redis."""

    def __init__(self, client: redis.Redis | None = None) -> None:
        self.client = client if client is not None else get_redis_client()

    def revoke_token(self, jti: str, ttl_seconds: int) -> None:
        """Store revoked access token JTI in Redis with a TTL in seconds."""
        if ttl_seconds <= 0:
            return
        try:
            self.client.set(name=jti, value="revoked", ex=ttl_seconds)
        except redis.RedisError as e:
            logger.warning("Failed to store revoked token %s in Redis: %s", jti, e)


def get_token_revocation_store() -> TokenRevocationStore:
    """FastAPI dependency provider for TokenRevocationStore."""
    return TokenRevocationStore()


class AttemptLimiter:
    """Per-account attempt counters in Redis, keyed by the SHA-256 of the email.

    Fixed window: the first hit starts the TTL. It fails open: if Redis is down
    the counters read 0, so an outage never locks anyone out of recovering or
    logging in (the gateway still limits by IP).
    """

    def __init__(self, client: redis.Redis | None = None) -> None:
        self.client = client if client is not None else get_redis_client()

    @staticmethod
    def _key(action: str, identifier: str) -> str:
        digest = hashlib.sha256(identifier.lower().strip().encode("utf-8")).hexdigest()
        return f"ratelimit:{action}:{digest}"

    def hit(self, action: str, identifier: str, window_seconds: int) -> int:
        """Count one attempt and return how many the window holds, this one included."""
        key = self._key(action, identifier)
        try:
            attempts = int(self.client.incr(key))
            if attempts == 1:
                self.client.expire(key, window_seconds)
            return attempts
        except redis.RedisError as e:
            logger.warning("Failed to count attempt for %s in Redis: %s", action, e)
            return 0

    def count(self, action: str, identifier: str) -> int:
        try:
            value = self.client.get(self._key(action, identifier))
            return int(value) if value is not None else 0
        except redis.RedisError as e:
            logger.warning("Failed to read attempts for %s in Redis: %s", action, e)
            return 0

    def reset(self, action: str, identifier: str) -> None:
        try:
            self.client.delete(self._key(action, identifier))
        except redis.RedisError as e:
            logger.warning("Failed to reset attempts for %s in Redis: %s", action, e)


def get_attempt_limiter() -> AttemptLimiter:
    """FastAPI dependency provider for AttemptLimiter."""
    return AttemptLimiter()


MFA_TOKEN_TTL_SECONDS = 5 * 60
MFA_MAX_ATTEMPTS = 5
# Longer than the 3 steps (90 s) a code stays acceptable, so the last step outlives replays.
MFA_LAST_STEP_TTL_SECONDS = 120


class MfaChallengeStore:
    """The second step of a 2FA login (SCRUM-23), in Redis.

    `mfa:<sha256(token)>` -> user id, 5 minutes, deleted when used. A counter
    next to it allows 5 wrong codes per token. `mfa:last-step:<user id>` holds
    the last TOTP step accepted, for the anti-replay. Unlike `AttemptLimiter`
    this FAILS CLOSED: if Redis is down, nobody gets past the second factor.
    """

    def __init__(self, client: redis.Redis | None = None) -> None:
        self.client = client if client is not None else get_redis_client()

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def create(self, user_id: uuid.UUID) -> str:
        """Open a challenge and return the opaque token (32 random bytes)."""
        token = secrets.token_urlsafe(32)
        self.client.set(
            f"mfa:{self._digest(token)}", str(user_id), ex=MFA_TOKEN_TTL_SECONDS
        )
        return token

    def get_user_id(self, token: str) -> uuid.UUID | None:
        value = self.client.get(f"mfa:{self._digest(token)}")
        if value is None:
            return None
        try:
            return uuid.UUID(str(value))
        except ValueError:
            return None

    def register_failure(self, token: str) -> int:
        """Count a wrong code. At the 5th the challenge is deleted. Returns the count."""
        digest = self._digest(token)
        attempts_key = f"mfa:attempts:{digest}"
        attempts = int(self.client.incr(attempts_key))
        if attempts == 1:
            self.client.expire(attempts_key, MFA_TOKEN_TTL_SECONDS)
        if attempts >= MFA_MAX_ATTEMPTS:
            self.client.delete(f"mfa:{digest}", attempts_key)
        return attempts

    def consume(self, token: str) -> bool:
        """Delete the challenge. False if it was already gone (used by someone else)."""
        digest = self._digest(token)
        self.client.delete(f"mfa:attempts:{digest}")
        return int(self.client.delete(f"mfa:{digest}")) == 1

    def last_step(self, user_id: uuid.UUID) -> int | None:
        value = self.client.get(f"mfa:last-step:{user_id}")
        return int(value) if value is not None else None

    def mark_step(self, user_id: uuid.UUID, step: int) -> None:
        self.client.set(
            f"mfa:last-step:{user_id}", str(step), ex=MFA_LAST_STEP_TTL_SECONDS
        )


def get_mfa_challenge_store() -> MfaChallengeStore:
    """FastAPI dependency provider for MfaChallengeStore."""
    return MfaChallengeStore()
