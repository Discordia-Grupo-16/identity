import uuid

from sqlmodel import Session

from app.domains.users.models import User
from app.domains.users.repositories import UserRepository


def _create(repo: UserRepository, name: str) -> User:
    return repo.create(
        User(email=f"{name.lower()}@example.com", name=name, hashed_password="x")
    )


def test_get_by_ids_returns_only_the_requested_users(session: Session) -> None:
    repo = UserRepository(session)
    ana = _create(repo, "Ana")
    beto = _create(repo, "Beto")
    _create(repo, "Carla")

    found = repo.get_by_ids([ana.id, beto.id])

    assert {u.id for u in found} == {ana.id, beto.id}


def test_get_by_ids_ignores_unknown_ids(session: Session) -> None:
    repo = UserRepository(session)
    ana = _create(repo, "Ana")

    found = repo.get_by_ids([ana.id, uuid.uuid4()])

    assert [u.id for u in found] == [ana.id]


def test_get_by_ids_with_empty_list_returns_nothing(session: Session) -> None:
    repo = UserRepository(session)
    _create(repo, "Ana")

    assert repo.get_by_ids([]) == []
