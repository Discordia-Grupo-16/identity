from unittest.mock import MagicMock, patch

import redis

from app.integrations.redis import (
    TokenRevocationStore,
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
