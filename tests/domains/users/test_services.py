import uuid
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from fastapi import status

from app.core.error import ProblemException
from app.domains.users.models import User
from app.domains.users.services import (
    UserService,
    is_suspended,
    user_to_public_response,
)


def _user(name: str = "Ana") -> User:
    return User(
        id=uuid.uuid4(),
        email=f"{name.lower()}@example.com",
        name=name,
        hashed_password="hash",
        avatar_url="https://cdn.example.com/a.png",
        bio="hola",
    )


def _service(users: list[User]) -> UserService:
    repository = MagicMock()
    repository.get_by_id.side_effect = lambda user_id: next(
        (u for u in users if u.id == user_id), None
    )
    repository.get_by_ids.side_effect = lambda ids: [u for u in users if u.id in ids]
    return UserService(repository, MagicMock())


def _suspended_user(name: str = "Ana") -> User:
    user = _user(name)
    user.suspended_at = datetime.now(timezone.utc)
    return user


def test_is_suspended_is_true_when_suspended_at_is_set() -> None:
    assert is_suspended(_suspended_user()) is True


def test_is_suspended_is_false_when_suspended_at_is_null() -> None:
    assert is_suspended(_user()) is False


def test_user_to_public_response_exposes_only_public_fields() -> None:
    user = _user()

    response = user_to_public_response(user)

    assert response.model_dump(mode="json") == {
        "id": str(user.id),
        "name": "Ana",
        "avatarUrl": "https://cdn.example.com/a.png",
        "bio": "hola",
    }


def test_get_public_user_returns_the_profile() -> None:
    user = _user()

    assert _service([user]).get_public_user(user.id).name == "Ana"


def test_get_public_user_unknown_raises_404() -> None:
    with pytest.raises(ProblemException) as exc:
        _service([]).get_public_user(uuid.uuid4())

    assert exc.value.status_code == status.HTTP_404_NOT_FOUND
    assert exc.value.detail_message == "El perfil no está disponible"


def test_get_public_user_suspended_raises_the_same_404() -> None:
    user = _suspended_user()

    with pytest.raises(ProblemException) as exc:
        _service([user]).get_public_user(user.id)

    assert exc.value.status_code == status.HTTP_404_NOT_FOUND
    assert exc.value.detail_message == "El perfil no está disponible"


def test_get_public_users_collapses_duplicate_ids() -> None:
    user = _user()
    service = _service([user])

    result = service.get_public_users([user.id, user.id])

    assert [p.id for p in result] == [user.id]
    service.repository.get_by_ids.assert_called_once_with([user.id])


def test_get_public_users_skips_suspended_and_unknown() -> None:
    ana, beto = _user("Ana"), _suspended_user("Beto")

    result = _service([ana, beto]).get_public_users([ana.id, beto.id, uuid.uuid4()])

    assert [p.id for p in result] == [ana.id]
