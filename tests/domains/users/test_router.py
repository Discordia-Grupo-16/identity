import uuid
from collections.abc import Coroutine
from datetime import datetime, timezone
from typing import Any
from unittest.mock import ANY, patch

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core.security import decode_access_token, verify_password
from app.domains.users.models import User
from app.domains.users.repositories import UserRepository
from app.integrations.events import get_event_publisher
from app.main import app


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


def _register_user(client: TestClient) -> uuid.UUID:
    response = client.post(
        "/users",
        json={
            "name": "Profile User",
            "email": "profile.user@example.com",
            "password": "ValidPassword123",
        },
    )
    assert response.status_code == 201
    return uuid.UUID(response.json()["data"]["user"]["id"])


def test_get_logged_user_profile_success(client: TestClient) -> None:
    """Verify that the authenticated user's profile is returned."""
    user_id = _register_user(client)

    response = client.get("/users/me", headers={"X-User-Id": str(user_id)})

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    user = response.json()["data"]
    assert user["id"] == str(user_id)
    assert user["name"] == "Profile User"
    assert user["email"] == "profile.user@example.com"
    assert user["role"] == "user"
    assert user["avatarUrl"] is None
    assert user["bio"] is None
    assert "password" not in user
    assert "hashed_password" not in user


def test_get_logged_user_profile_includes_uploaded_avatar(client: TestClient) -> None:
    """Verify an avatar upload is visible in the logged-in user's profile."""
    registration = client.post(
        "/users",
        json={
            "name": "Avatar User",
            "email": "avatar.user@example.com",
            "password": "ValidPassword123",
        },
    )
    assert registration.status_code == 201

    login = client.post(
        "/sessions",
        json={
            "email": "avatar.user@example.com",
            "password": "ValidPassword123",
        },
    )
    assert login.status_code == 200
    user_id = uuid.UUID(login.json()["data"]["user"]["id"])
    headers = {"X-User-Id": str(user_id)}
    image_content = b"\x89PNG\r\n\x1a\n"
    base_avatar_url = (
        f"https://res.cloudinary.com/demo/image/upload/discordia/avatars/{user_id}"
    )

    with patch("app.domains.users.services.cloudinary.uploader.upload") as mock_upload:
        mock_upload.return_value = {"secure_url": base_avatar_url}
        upload = client.put(
            "/users/me/avatar",
            headers=headers,
            files={"file": ("avatar.png", image_content, "image/png")},
        )

    assert upload.status_code == 200
    mock_upload.assert_called_once_with(
        image_content,
        public_id=f"discordia/avatars/{user_id}",
        overwrite=True,
        invalidate=True,
        allowed_formats=["jpg", "jpeg", "png", "webp"],
    )

    profile = client.get("/users/me", headers=headers)

    assert profile.status_code == 200
    data = profile.json()["data"]
    assert data["id"] == str(user_id)
    assert data["avatarUrl"] == upload.json()["data"]["avatarUrl"]
    assert data["avatarUrl"].startswith(base_avatar_url + "?t=")


def test_update_logged_user_profile_success(client: TestClient) -> None:
    """Verify that the authenticated user's name and bio can be updated."""
    user_id = _register_user(client)

    response = client.patch(
        "/users/me",
        headers={"X-User-Id": str(user_id)},
        json={"name": "Updated User", "bio": "Updated profile biography."},
    )

    assert response.status_code == 200
    user = response.json()["data"]
    assert user["id"] == str(user_id)
    assert user["name"] == "Updated User"
    assert user["bio"] == "Updated profile biography."
    assert user["email"] == "profile.user@example.com"

    profile_response = client.get("/users/me", headers={"X-User-Id": str(user_id)})
    assert profile_response.status_code == 200
    assert profile_response.json()["data"]["name"] == "Updated User"
    assert profile_response.json()["data"]["bio"] == "Updated profile biography."


def test_update_logged_user_profile_avatar_success(client: TestClient) -> None:
    """Verify that a supported avatar file is accepted."""
    user_id = _register_user(client)

    with patch("app.domains.users.services.cloudinary.uploader.upload") as mock_upload:
        mock_upload.return_value = {
            "secure_url": "https://res.cloudinary.com/demo/image/upload/v123456/avatar.png"
        }

        response = client.put(
            "/users/me/avatar",
            headers={"X-User-Id": str(user_id)},
            files={"file": ("avatar.png", b"\x89PNG\r\n\x1a\n", "image/png")},
        )

    assert response.status_code == 200
    user = response.json()["data"]
    assert user["id"] == str(user_id)
    assert user["email"] == "profile.user@example.com"
    avatar_url = user["avatarUrl"]
    assert avatar_url.startswith(
        "https://res.cloudinary.com/demo/image/upload/v123456/avatar.png?t="
    )
    assert avatar_url.rsplit("?t=", 1)[1].isdigit()
    mock_upload.assert_called_once_with(
        ANY,
        public_id=f"discordia/avatars/{user_id}",
        overwrite=True,
        invalidate=True,
        allowed_formats=["jpg", "jpeg", "png", "webp"],
    )


@pytest.mark.parametrize(
    ("filename", "content_type", "content"),
    [
        ("avatar.jpg", "image/jpeg", b"\xff\xd8\xff"),
        ("avatar.webp", "image/webp", b"RIFF\x00\x00\x00\x00WEBP"),
    ],
)
def test_update_logged_user_profile_avatar_accepts_supported_formats(
    client: TestClient,
    filename: str,
    content_type: str,
    content: bytes,
) -> None:
    """Verify that JPEG and WebP files are accepted based on their content."""
    user_id = _register_user(client)

    with patch("app.domains.users.services.cloudinary.uploader.upload") as mock_upload:
        mock_upload.return_value = {
            "secure_url": f"https://res.cloudinary.com/demo/image/upload/{filename}"
        }
        response = client.put(
            "/users/me/avatar",
            headers={"X-User-Id": str(user_id)},
            files={"file": (filename, content, content_type)},
        )

    assert response.status_code == 200
    assert response.json()["data"]["avatarUrl"].startswith(
        f"https://res.cloudinary.com/demo/image/upload/{filename}?t="
    )
    mock_upload.assert_called_once_with(
        content,
        public_id=f"discordia/avatars/{user_id}",
        overwrite=True,
        invalidate=True,
        allowed_formats=["jpg", "jpeg", "png", "webp"],
    )


def test_update_logged_user_profile_avatar_rejects_unsupported_format(
    client: TestClient,
) -> None:
    """Verify that unsupported avatar formats return an RFC 7807 response."""
    user_id = _register_user(client)

    response = client.put(
        "/users/me/avatar",
        headers={"X-User-Id": str(user_id)},
        files={"file": ("avatar.gif", b"fake gif content", "image/gif")},
    )

    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "Formato de archivo no soportado"
    assert body["detail"] == "Use JPEG, PNG o WebP."
    assert body["instance"] == "/users/me/avatar"


def test_update_logged_user_profile_avatar_rejects_invalid_magic_bytes(
    client: TestClient,
) -> None:
    """Verify that a misleading Content-Type cannot bypass image validation."""
    user_id = _register_user(client)

    with patch("app.domains.users.services.cloudinary.uploader.upload") as mock_upload:
        response = client.put(
            "/users/me/avatar",
            headers={"X-User-Id": str(user_id)},
            files={"file": ("avatar.png", b"no soy una imagen real", "image/png")},
        )

    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "Formato de archivo no soportado"
    assert body["detail"] == "Use JPEG, PNG o WebP."
    assert body["instance"] == "/users/me/avatar"
    mock_upload.assert_not_called()


def test_update_logged_user_profile_avatar_rejects_empty_file(
    client: TestClient,
) -> None:
    """Verify that an empty avatar file returns an RFC 7807 response."""
    user_id = _register_user(client)

    with patch("app.domains.users.services.cloudinary.uploader.upload") as mock_upload:
        response = client.put(
            "/users/me/avatar",
            headers={"X-User-Id": str(user_id)},
            files={"file": ("avatar.png", b"", "image/png")},
        )

    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "Archivo vacío"
    assert body["detail"] == "El archivo está vacío."
    assert body["instance"] == "/users/me/avatar"
    mock_upload.assert_not_called()


def test_update_logged_user_profile_avatar_handles_cloudinary_error(
    client: TestClient,
) -> None:
    """Verify that a Cloudinary failure returns a service unavailable response."""
    user_id = _register_user(client)

    with patch(
        "app.domains.users.services.cloudinary.uploader.upload",
        side_effect=RuntimeError("Cloudinary unavailable"),
    ) as mock_upload:
        response = client.put(
            "/users/me/avatar",
            headers={"X-User-Id": str(user_id)},
            files={"file": ("avatar.png", b"\x89PNG\r\n\x1a\n", "image/png")},
        )

    assert response.status_code == 503
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "Servicio no disponible"
    assert body["detail"] == "Error al subir la imagen a la nube."
    assert body["instance"] == "/users/me/avatar"
    mock_upload.assert_called_once_with(
        b"\x89PNG\r\n\x1a\n",
        public_id=f"discordia/avatars/{user_id}",
        overwrite=True,
        invalidate=True,
        allowed_formats=["jpg", "jpeg", "png", "webp"],
    )


def test_update_logged_user_profile_avatar_handles_cloudinary_timeout(
    client: TestClient,
) -> None:
    """Verify that a Cloudinary timeout returns a gateway timeout response."""
    user_id = _register_user(client)

    async def raise_timeout(
        awaitable: Coroutine[Any, Any, Any], timeout: float
    ) -> None:
        awaitable.close()
        raise TimeoutError

    with patch(
        "app.domains.users.services.asyncio.wait_for",
        side_effect=raise_timeout,
    ):
        response = client.put(
            "/users/me/avatar",
            headers={"X-User-Id": str(user_id)},
            files={"file": ("avatar.png", b"\x89PNG\r\n\x1a\n", "image/png")},
        )

    assert response.status_code == 504
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "Tiempo de espera agotado"
    assert body["detail"] == "La subida de la imagen tardó demasiado tiempo."
    assert body["instance"] == "/users/me/avatar"


def test_get_logged_user_profile_returns_not_found_for_unknown_user(
    client: TestClient,
) -> None:
    """Verify that a profile request for an unknown user returns 404."""
    response = client.get("/users/me", headers={"X-User-Id": str(uuid.uuid4())})

    assert response.status_code == 404
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "Usuario no encontrado"
    assert body["detail"] == "El usuario solicitado no existe"
    assert body["instance"] == "/users/me"


def test_update_logged_user_profile_returns_not_found_for_unknown_user(
    client: TestClient,
) -> None:
    """Verify that updating an unknown user's profile returns 404."""
    response = client.patch(
        "/users/me",
        headers={"X-User-Id": str(uuid.uuid4())},
        json={"name": "Updated User", "bio": "Updated biography."},
    )

    assert response.status_code == 404
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["title"] == "Usuario no encontrado"


def test_update_logged_user_profile_rejects_invalid_data(
    client: TestClient,
) -> None:
    """Verify that invalid profile data returns 422."""
    user_id = _register_user(client)

    response = client.patch(
        "/users/me",
        headers={"X-User-Id": str(user_id)},
        json={"name": "", "bio": "Updated biography."},
    )

    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "Error de validación"
    assert "name" in body["detail"]
    assert body["instance"] == "/users/me"


def test_update_logged_user_profile_avatar_returns_not_found_for_unknown_user(
    client: TestClient,
) -> None:
    """Verify that uploading an avatar for an unknown user returns 404."""
    response = client.put(
        "/users/me/avatar",
        headers={"X-User-Id": str(uuid.uuid4())},
        files={"file": ("avatar.png", b"fake png content", "image/png")},
    )

    assert response.status_code == 404
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["title"] == "Usuario no encontrado"


def test_update_logged_user_profile_avatar_rejects_large_file(
    client: TestClient,
) -> None:
    """Verify that avatar files larger than 5 MB return 422."""
    user_id = _register_user(client)

    response = client.put(
        "/users/me/avatar",
        headers={"X-User-Id": str(user_id)},
        files={"file": ("avatar.png", b"x" * (5 * 1024 * 1024 + 1), "image/png")},
    )

    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "Archivo demasiado grande"
    assert body["detail"] == "El archivo supera los 5MB permitidos."
    assert body["instance"] == "/users/me/avatar"


def test_update_logged_user_profile_avatar_requires_file(
    client: TestClient,
) -> None:
    """Verify that an avatar upload without a file returns 422."""
    user_id = _register_user(client)

    response = client.put(
        "/users/me/avatar",
        headers={"X-User-Id": str(user_id)},
    )

    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["title"] == "Error de validación"


def test_user_profile_endpoints_require_user_header(client: TestClient) -> None:
    """Verify that profile endpoints reject requests without X-User-Id."""
    response = client.get("/users/me")

    assert response.status_code == 422
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["title"] == "Error de validación"


def test_user_profile_endpoints_reject_invalid_user_header(
    client: TestClient,
) -> None:
    """Verify that profile endpoints reject malformed X-User-Id values."""
    response = client.get("/users/me", headers={"X-User-Id": "not-a-uuid"})

    assert response.status_code == 401
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["title"] == "No autenticado"
    assert body["detail"] == "Header X-User-Id inválido"
    assert body["instance"] == "/users/me"


def _register(client: TestClient, name: str, email: str) -> dict:
    response = client.post(
        "/users",
        json={"name": name, "email": email, "password": "ValidPassword123"},
    )
    assert response.status_code == 201
    return response.json()["data"]["user"]


def _suspend(session: Session, user_id: str) -> None:
    user = session.get(User, uuid.UUID(user_id))
    assert user is not None
    user.suspended_at = datetime.now(timezone.utc)
    session.add(user)
    session.commit()


def test_public_profile_returns_only_public_fields_ca2(client: TestClient) -> None:
    """CA 2: el perfil público no expone email, rol ni otros datos privados."""
    viewer = _register(client, "Viewer", "viewer@example.com")
    target = _register(client, "Target", "target@example.com")

    response = client.get(f"/users/{target['id']}", headers={"X-User-Id": viewer["id"]})

    assert response.status_code == 200
    assert response.json() == {
        "data": {
            "id": target["id"],
            "name": "Target",
            "avatarUrl": None,
            "bio": None,
        }
    }


def test_public_profile_requires_session(client: TestClient) -> None:
    target = _register(client, "Target", "target@example.com")

    response = client.get(f"/users/{target['id']}")

    assert response.status_code == 422  # falta X-User-Id: el gateway siempre lo manda


def test_public_profile_unknown_user_returns_404(client: TestClient) -> None:
    viewer = _register(client, "Viewer", "viewer@example.com")

    response = client.get(f"/users/{uuid.uuid4()}", headers={"X-User-Id": viewer["id"]})

    assert response.status_code == 404
    assert response.json()["detail"] == "El perfil no está disponible"


def _suspend(session: Session, user_id: str) -> None:
    user = session.get(User, uuid.UUID(user_id))
    assert user is not None
    user.suspended_at = datetime.now(timezone.utc)
    session.add(user)
    session.commit()


def test_public_profile_suspended_looks_like_unknown_ca3(
    client: TestClient, session: Session
) -> None:
    """CA 3: una cuenta suspendida responde igual que una inexistente."""
    viewer = _register(client, "Viewer", "viewer@example.com")
    target = _register(client, "Target", "target@example.com")
    _suspend(session, target["id"])

    suspended = client.get(
        f"/users/{target['id']}", headers={"X-User-Id": viewer["id"]}
    )
    unknown = client.get(f"/users/{uuid.uuid4()}", headers={"X-User-Id": viewer["id"]})

    assert suspended.status_code == unknown.status_code == 404
    assert suspended.json()["detail"] == unknown.json()["detail"]
    assert suspended.json()["title"] == unknown.json()["title"]


def test_public_profiles_batch_skips_unknown_and_suspended(
    client: TestClient, session: Session
) -> None:
    viewer = _register(client, "Viewer", "viewer@example.com")
    ana = _register(client, "Ana", "ana@example.com")
    beto = _register(client, "Beto", "beto@example.com")
    _suspend(session, beto["id"])

    ids = ",".join([ana["id"], beto["id"], str(uuid.uuid4()), ana["id"]])
    response = client.get(
        "/users", params={"ids": ids}, headers={"X-User-Id": viewer["id"]}
    )

    assert response.status_code == 200
    data = response.json()["data"]
    assert [u["id"] for u in data] == [ana["id"]]
    assert set(data[0]) == {"id", "name", "avatarUrl", "bio"}


@pytest.mark.parametrize("ids", ["", "not-a-uuid", f"{uuid.uuid4()},oops"])
def test_public_profiles_batch_rejects_bad_ids(client: TestClient, ids: str) -> None:
    viewer = _register(client, "Viewer", "viewer@example.com")

    response = client.get(
        "/users", params={"ids": ids}, headers={"X-User-Id": viewer["id"]}
    )

    assert response.status_code == 422


def test_public_profiles_batch_caps_at_100_ids(client: TestClient) -> None:
    viewer = _register(client, "Viewer", "viewer@example.com")

    ok = client.get(
        "/users",
        params={"ids": ",".join(str(uuid.uuid4()) for _ in range(100))},
        headers={"X-User-Id": viewer["id"]},
    )
    too_many = client.get(
        "/users",
        params={"ids": ",".join(str(uuid.uuid4()) for _ in range(101))},
        headers={"X-User-Id": viewer["id"]},
    )

    assert ok.status_code == 200
    assert too_many.status_code == 422


def test_users_me_is_not_shadowed_by_public_profile_route(client: TestClient) -> None:
    viewer = _register(client, "Viewer", "viewer@example.com")

    response = client.get("/users/me", headers={"X-User-Id": viewer["id"]})

    assert response.status_code == 200
    assert response.json()["data"]["email"] == "viewer@example.com"


class _RecordingPublisher:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict, str | None]] = []

    def publish(self, event_type: str, data: dict, correlation_id: str | None) -> None:
        self.events.append((event_type, data, correlation_id))


@pytest.fixture
def publisher(client: TestClient) -> _RecordingPublisher:
    # `client` clears dependency_overrides on teardown, so there is no cleanup here.
    recorder = _RecordingPublisher()
    app.dependency_overrides[get_event_publisher] = lambda: recorder
    return recorder


def test_update_profile_publishes_profile_updated_with_only_the_user_id(
    client: TestClient, publisher: _RecordingPublisher
) -> None:
    user_id = _register_user(client)
    correlation_id = str(uuid.uuid4())

    response = client.patch(
        "/users/me",
        headers={"X-User-Id": str(user_id), "X-Correlation-Id": correlation_id},
        json={"name": "Updated User", "bio": "New bio."},
    )

    assert response.status_code == 200
    assert publisher.events == [
        ("identity.user.profile-updated", {"userId": str(user_id)}, correlation_id)
    ]


def test_update_profile_with_invalid_body_publishes_nothing(
    client: TestClient, publisher: _RecordingPublisher
) -> None:
    user_id = _register_user(client)

    response = client.patch(
        "/users/me",
        headers={"X-User-Id": str(user_id)},
        json={"name": "", "bio": "x"},
    )

    assert response.status_code == 422
    assert publisher.events == []


def test_update_avatar_publishes_profile_updated(
    client: TestClient, publisher: _RecordingPublisher
) -> None:
    user_id = _register_user(client)

    with patch("app.domains.users.services.cloudinary.uploader.upload") as mock_upload:
        mock_upload.return_value = {
            "secure_url": "https://res.cloudinary.com/demo/image/upload/v1/a.png"
        }
        response = client.put(
            "/users/me/avatar",
            headers={"X-User-Id": str(user_id)},
            files={"file": ("avatar.png", b"\x89PNG\r\n\x1a\n", "image/png")},
        )

    assert response.status_code == 200
    assert publisher.events == [
        ("identity.user.profile-updated", {"userId": str(user_id)}, None)
    ]


def test_failed_avatar_upload_publishes_nothing(
    client: TestClient, publisher: _RecordingPublisher
) -> None:
    user_id = _register_user(client)

    response = client.put(
        "/users/me/avatar",
        headers={"X-User-Id": str(user_id)},
        files={"file": ("avatar.gif", b"fake gif content", "image/gif")},
    )

    assert response.status_code == 422
    assert publisher.events == []
