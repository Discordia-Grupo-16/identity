import uuid

from app.domains.users.schemas import PublicUserResponse, UserResponse


def test_public_user_response_has_no_private_fields() -> None:
    public_fields = set(PublicUserResponse.model_fields)

    assert public_fields == {"id", "name", "avatarUrl", "bio"}
    # Lo que tiene UserResponse y no es público (CA 2 del perfil público).
    assert {"email", "role", "createdAt"} <= set(UserResponse.model_fields)
    assert not {"email", "role", "createdAt"} & public_fields


def test_public_user_response_ignores_private_data_it_is_given() -> None:
    response = PublicUserResponse.model_validate(
        {
            "id": str(uuid.uuid4()),
            "name": "Ana",
            "email": "ana@example.com",
            "role": "admin",
        }
    )

    dumped = response.model_dump()
    assert "email" not in dumped
    assert "role" not in dumped
    assert dumped["avatarUrl"] is None
    assert dumped["bio"] is None
