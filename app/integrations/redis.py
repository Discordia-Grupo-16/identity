import logging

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
            self.client.setex(name=jti, time=ttl_seconds, value="revoked")
        except redis.RedisError as e:
            logger.warning("Failed to store revoked token %s in Redis: %s", jti, e)


def get_token_revocation_store() -> TokenRevocationStore:
    """FastAPI dependency provider for TokenRevocationStore."""
    return TokenRevocationStore()
