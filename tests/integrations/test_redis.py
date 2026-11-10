import hashlib
from unittest.mock import MagicMock, patch

import redis

from app.integrations.redis import (
    AttemptLimiter,
    TokenRevocationStore,
    get_attempt_limiter,
    get_redis_client,
    get_redis_pool,
    get_token_revocation_store,
)


def test_token_revocation_store_revoke_success():
    mock_client = MagicMock()
    store = TokenRevocationStore(client=mock_client)

    store.revoke_token(jti="test-jti-123", ttl_seconds=300)

    mock_client.set.assert_called_once_with(
        name="test-jti-123", value="revoked", ex=300
    )


def test_token_revocation_store_revoke_zero_or_negative_ttl():
    mock_client = MagicMock()
    store = TokenRevocationStore(client=mock_client)

    store.revoke_token(jti="test-jti-123", ttl_seconds=0)
    store.revoke_token(jti="test-jti-123", ttl_seconds=-10)

    mock_client.set.assert_not_called()


def test_token_revocation_store_handles_redis_error(caplog):
    mock_client = MagicMock()
    mock_client.set.side_effect = redis.ConnectionError("Redis connection refused")
    store = TokenRevocationStore(client=mock_client)

    # Must not raise an exception
    store.revoke_token(jti="test-jti-123", ttl_seconds=300)

    assert "Failed to store revoked token test-jti-123 in Redis" in caplog.text


def test_get_token_revocation_store_dependency():
    store = get_token_revocation_store()
    assert isinstance(store, TokenRevocationStore)


def test_get_redis_pool_and_client():
    with (
        patch("redis.ConnectionPool") as mock_pool_cls,
        patch("redis.Redis") as mock_redis_cls,
    ):
        import app.integrations.redis as redis_mod

        # Reset singletons for testing
        redis_mod._redis_pool = None
        redis_mod._redis_client = None

        pool = get_redis_pool()
        assert pool is not None
        mock_pool_cls.assert_called_once()

        client = get_redis_client()
        assert client is not None
        mock_redis_cls.assert_called_once()

        # Repeated calls return same singletons
        assert get_redis_pool() is pool
        assert get_redis_client() is client


# --- AttemptLimiter ---


class _Counters:
    """Just enough of Redis for AttemptLimiter."""

    def __init__(self):
        self.values = {}
        self.expires = []

    def incr(self, key):
        self.values[key] = self.values.get(key, 0) + 1
        return self.values[key]

    def expire(self, key, seconds):
        self.expires.append((key, seconds))

    def get(self, key):
        value = self.values.get(key)
        return None if value is None else str(value)

    def delete(self, key):
        self.values.pop(key, None)


def test_attempt_limiter_keys_hash_the_normalized_email():
    client = _Counters()
    limiter = AttemptLimiter(client=client)

    limiter.hit("login", " Ana@Example.com ", 900)
    limiter.hit("login", "ana@example.com", 900)

    digest = hashlib.sha256(b"ana@example.com").hexdigest()
    assert client.values == {f"ratelimit:login:{digest}": 2}
    assert "ana@example.com" not in next(iter(client.values))


def test_attempt_limiter_sets_the_ttl_on_the_first_hit_only():
    client = _Counters()
    limiter = AttemptLimiter(client=client)

    assert [limiter.hit("login", "a@b.com", 900) for _ in range(3)] == [1, 2, 3]

    assert len(client.expires) == 1
    assert client.expires[0][1] == 900


def test_attempt_limiter_count_and_reset():
    limiter = AttemptLimiter(client=_Counters())

    assert limiter.count("login", "a@b.com") == 0
    limiter.hit("login", "a@b.com", 900)
    limiter.hit("login", "a@b.com", 900)
    assert limiter.count("login", "a@b.com") == 2
    assert limiter.count("password-reset", "a@b.com") == 0

    limiter.reset("login", "a@b.com")
    assert limiter.count("login", "a@b.com") == 0


def test_attempt_limiter_fails_open_when_redis_is_down(caplog):
    mock_client = MagicMock()
    mock_client.incr.side_effect = redis.ConnectionError("refused")
    mock_client.get.side_effect = redis.ConnectionError("refused")
    mock_client.delete.side_effect = redis.ConnectionError("refused")
    limiter = AttemptLimiter(client=mock_client)

    assert limiter.hit("login", "a@b.com", 900) == 0
    assert limiter.count("login", "a@b.com") == 0
    limiter.reset("login", "a@b.com")

    assert "Failed to count attempt for login in Redis" in caplog.text


def test_get_attempt_limiter_returns_a_limiter():
    with patch("app.integrations.redis.get_redis_client"):
        assert isinstance(get_attempt_limiter(), AttemptLimiter)
