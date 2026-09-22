import uuid
from datetime import timedelta

from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_access_token,
    decode_token,
    get_password_hash,
    hash_token,
    verify_password,
)


def test_password_hashing_and_verification():
    raw_password = "SecurePassword123"
    hashed = get_password_hash(raw_password)

    assert hashed != raw_password
    assert hashed.startswith("$argon2")
    assert verify_password(raw_password, hashed) is True
    assert verify_password("WrongPassword123", hashed) is False


def test_create_and_decode_access_token():
    user_id = uuid.uuid4()
    role = "user"

    token, expires_in = create_access_token(user_id=user_id, role=role)

    assert isinstance(token, str)
    assert expires_in > 0

    payload = decode_access_token(token)
    assert payload is not None
    assert payload["sub"] == str(user_id)
    assert payload["role"] == role
    assert "iat" in payload
    assert "exp" in payload
    assert payload["exp"] - payload["iat"] == expires_in


def test_create_access_token_with_custom_expires_delta():
    user_id = uuid.uuid4()
    role = "staff"
    delta = timedelta(minutes=5)

    token, expires_in = create_access_token(
        user_id=user_id, role=role, expires_delta=delta
    )
    assert expires_in == 300

    payload = decode_access_token(token)
    assert payload is not None
    assert payload["sub"] == str(user_id)
    assert payload["role"] == "staff"


def test_decode_invalid_access_token():
    assert decode_access_token("invalid.jwt.token") is None


def test_create_refresh_token():
    user_id = uuid.uuid4()
    token = create_refresh_token(user_id)

    assert isinstance(token, str)
    payload = decode_access_token(token)
    assert payload is not None
    assert payload["sub"] == str(user_id)
    assert payload["token_type"] == "refresh"
    assert "jti" in payload
    # Also verify decode_token decodes the same payload
    assert decode_token(token) == payload


def test_create_tokens_with_explicit_jti():
    user_id = uuid.uuid4()
    custom_jti = "custom-uuid-jti-123"

    access_token, _ = create_access_token(user_id=user_id, role="user", jti=custom_jti)
    access_payload = decode_access_token(access_token)
    assert access_payload is not None
    assert access_payload["jti"] == custom_jti

    refresh_token = create_refresh_token(user_id=user_id, jti=custom_jti)
    refresh_payload = decode_access_token(refresh_token)
    assert refresh_payload is not None
    assert refresh_payload["jti"] == custom_jti


def test_hash_token():
    import hashlib

    sample_token = "some.jwt.token.string"
    expected_hash = hashlib.sha256(sample_token.encode("utf-8")).hexdigest()
    assert hash_token(sample_token) == expected_hash

