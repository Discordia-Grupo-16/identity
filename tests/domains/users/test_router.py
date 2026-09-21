import uuid

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core.security import decode_access_token, verify_password
from app.domains.users.models import User
from app.domains.users.repositories import UserRepository


def test_register_user_success_ca1(client: TestClient, session: Session) -> None:
    """CA 1: Verify successful registration with valid name, email and password."""
    payload = {
        "name": "Jane Doe",
        "email": "jane.doe@example.com",
        "password": "ValidPassword123",
    }

    response = client.post("/users", json=payload)

    assert response.status_code == 201
    assert response.headers["content-type"] == "application/json"

    data = response.json().get("data")
    assert data is not None

    user = data["user"]
    assert user["name"] == "Jane Doe"
    assert user["email"] == "jane.doe@example.com"
    assert user["role"] == "user"
    assert user["avatarUrl"] is None
    assert user["bio"] is None
    assert "createdAt" in user
    assert "password" not in user
    assert "hashed_password" not in user

    # Validate UUID format
    user_id = uuid.UUID(user["id"])

    # Validate tokens
    assert isinstance(data["accessToken"], str)
    assert isinstance(data["refreshToken"], str)
    assert data["expiresIn"] == 900

    token_payload = decode_access_token(data["accessToken"])
    assert token_payload is not None
    assert token_payload["sub"] == str(user_id)
    assert token_payload["role"] == "user"

    # Verify persistence and password hashing in database
    db_user = session.exec(select(User).where(User.id == user_id)).first()
    assert db_user is not None
    assert db_user.email == "jane.doe@example.com"
    assert db_user.name == "Jane Doe"
    assert db_user.hashed_password != payload["password"]
    assert verify_password(payload["password"], db_user.hashed_password) is True

    # Verify repository get_by_id
    repo = UserRepository(session)
    assert repo.get_by_id(user_id) is not None
    assert repo.get_by_id(uuid.uuid4()) is None


def test_register_user_duplicate_email_ca2(client: TestClient) -> None:
    """CA 2: Verify duplicate email returns 409 Conflict with RFC 7807 problem json."""
    payload = {
        "name": "First User",
        "email": "duplicate@example.com",
        "password": "StrongPassword1",
    }
    first_response = client.post("/users", json=payload)
    assert first_response.status_code == 201

    # Attempt to register again with identical email
    second_response = client.post(
        "/users",
        json={
            "name": "Second User",
            "email": "duplicate@example.com",
            "password": "OtherStrongPassword2",
        },
    )
    assert second_response.status_code == 409
    assert second_response.headers["content-type"] == "application/problem+json"

    body = second_response.json()
    assert body["type"] == "about:blank"
    assert body["title"] == "Conflicto de registro"
    assert body["status"] == 409
    assert body["detail"] == "El correo electrónico ya está en uso"
    assert body["instance"] == "/users"

    # Attempt to register with same email in uppercase (case-insensitive check)
    third_response = client.post(
        "/users",
        json={
            "name": "Third User",
            "email": "DUPLICATE@EXAMPLE.COM",
            "password": "OtherStrongPassword3",
        },
    )
    assert third_response.status_code == 409


@pytest.mark.parametrize(
    "invalid_email",
    [
        "not-an-email",
        "missingatsign.com",
        "user@",
        "@domain.com",
        "user@.com",
    ],
)
def test_register_user_invalid_email_ca3(
    client: TestClient, invalid_email: str
) -> None:
    """CA 3: Verify invalid email formats return 422 Unprocessable Entity."""
    response = client.post(
        "/users",
        json={
            "name": "Test User",
            "email": invalid_email,
            "password": "ValidPassword123",
        },
    )
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"

    body = response.json()
    assert body["type"] == "about:blank"
    assert body["title"] == "Error de validación"
    assert body["status"] == 422
    assert "email" in body["detail"]
    assert body["instance"] == "/users"


@pytest.mark.parametrize(
    "insecure_password",
    [
        "Short1A",  # Less than 8 chars
        "nouppercase123",  # Missing uppercase
        "NOLOWERCASE123",  # Missing lowercase
        "NoDigitsInPassword",  # Missing digit
    ],
)
def test_register_user_insecure_password_ca4(
    client: TestClient, insecure_password: str
) -> None:
    """CA 4: Verify insecure passwords that violate security rules return 422."""
    response = client.post(
        "/users",
        json={
            "name": "Test User",
            "email": "secure.password.test@example.com",
            "password": insecure_password,
        },
    )
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"

    body = response.json()
    assert body["type"] == "about:blank"
    assert body["title"] == "Error de validación"
    assert body["status"] == 422
    assert "password" in body["detail"].lower()
    assert body["instance"] == "/users"


def test_register_user_api_v1_prefix(client: TestClient) -> None:
    """Verify endpoint is accessible via /api/v1/users prefix as well."""
    response = client.post(
        "/api/v1/users",
        json={
            "name": "Jane V1",
            "email": "jane.v1@example.com",
            "password": "ValidPassword123",
        },
    )
    assert response.status_code == 201
    assert response.json()["data"]["user"]["email"] == "jane.v1@example.com"


def test_register_user_empty_or_whitespace_name(client: TestClient) -> None:
    """Verify empty or blank names are rejected with 422."""
    response = client.post(
        "/users",
        json={
            "name": "   ",
            "email": "valid@example.com",
            "password": "ValidPassword123",
        },
    )
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert "nombre" in body["detail"].lower()
