import uuid
from datetime import datetime, timezone

from sqlmodel import Session, text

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


def test_read_suspended_at_for_share_is_none_for_an_active_user(
    session: Session,
) -> None:
    repo = UserRepository(session)
    ana = _create(repo, "Ana")

    assert repo.read_suspended_at_for_share(ana.id) is None


def test_read_suspended_at_for_share_is_none_for_an_unknown_user(
    session: Session,
) -> None:
    assert UserRepository(session).read_suspended_at_for_share(uuid.uuid4()) is None


def test_read_suspended_at_for_share_sees_a_suspension_committed_elsewhere(
    session: Session,
) -> None:
    repo = UserRepository(session)
    ana = _create(repo, "Ana")
    assert repo.get_by_id(ana.id).suspended_at is None  # loaded in the identity map

    now = datetime.now(timezone.utc)
    session.exec(
        text("UPDATE users SET suspended_at = :now WHERE id = :id").bindparams(
            now=now, id=ana.id
        )
    )
    session.commit()

    assert repo.read_suspended_at_for_share(ana.id) is not None


def test_read_suspended_at_for_share_leaves_no_transaction_open(
    session: Session,
) -> None:
    repo = UserRepository(session)
    ana = _create(repo, "Ana")

    repo.read_suspended_at_for_share(ana.id)

    assert not session.in_transaction()
