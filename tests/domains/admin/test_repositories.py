from datetime import datetime, timezone

import pytest
from sqlmodel import Session

from app.domains.admin.repositories import AdminUserRepository, escape_like
from app.domains.users.models import User


def make_user(
    session: Session,
    email: str,
    name: str,
    *,
    created_at: datetime | None = None,
    suspended: bool = False,
) -> User:
    user = User(email=email, name=name, hashed_password="x")
    if created_at is not None:
        user.created_at = created_at
    if suspended:
        user.suspended_at = datetime.now(timezone.utc)
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def list_all(session: Session, **kwargs):
    params = {"search": None, "status": None, "limit": 20, "offset": 0} | kwargs
    return AdminUserRepository(session).list_users(**params)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("a_b", "a\\_b"), ("100%", "100\\%"), ("a\\b", "a\\\\b"), ("plain", "plain")],
)
def test_escape_like_escapes_wildcards_and_backslash(raw: str, expected: str):
    assert escape_like(raw) == expected


def test_list_users_search_matches_email_case_insensitive_ca1(session: Session):
    make_user(session, "ana.perez@example.com", "Ana Perez")
    make_user(session, "bob@example.com", "Bob")

    users, total = list_all(session, search="ANA")

    assert [u.email for u in users] == ["ana.perez@example.com"]
    assert total == 1


def test_list_users_search_matches_name_partial_ca1(session: Session):
    make_user(session, "a@example.com", "Ana García")
    make_user(session, "b@example.com", "Bob")

    users, _ = list_all(session, search="garc")

    assert [u.name for u in users] == ["Ana García"]


def test_list_users_search_wildcards_are_literal_ca1(session: Session):
    make_user(session, "with_underscore@example.com", "Plain")
    make_user(session, "other@example.com", "Other")

    underscore, _ = list_all(session, search="_")
    percent, _ = list_all(session, search="%")

    assert [u.email for u in underscore] == ["with_underscore@example.com"]
    assert percent == []


def test_list_users_filters_suspended_ca2(session: Session):
    make_user(session, "a@example.com", "A", suspended=True)
    make_user(session, "b@example.com", "B")

    users, total = list_all(session, status="suspended")

    assert [u.email for u in users] == ["a@example.com"]
    assert total == 1


def test_list_users_filters_active_ca2(session: Session):
    make_user(session, "a@example.com", "A", suspended=True)
    make_user(session, "b@example.com", "B")

    users, total = list_all(session, status="active")

    assert [u.email for u in users] == ["b@example.com"]
    assert total == 1


def test_list_users_combines_search_and_status(session: Session):
    make_user(session, "ana1@example.com", "Ana", suspended=True)
    make_user(session, "ana2@example.com", "Ana")
    make_user(session, "bob@example.com", "Bob", suspended=True)

    users, total = list_all(session, search="ana", status="suspended")

    assert [u.email for u in users] == ["ana1@example.com"]
    assert total == 1


def test_list_users_total_counts_filtered_not_page(session: Session):
    for i in range(5):
        make_user(session, f"match{i}@example.com", "Match")
    make_user(session, "other@example.com", "Other")

    users, total = list_all(session, search="match", limit=2)

    assert len(users) == 2
    assert total == 5


def test_list_users_order_is_stable_with_equal_created_at(session: Session):
    same_instant = datetime.now(timezone.utc)
    created = {
        make_user(session, f"u{i}@example.com", f"U{i}", created_at=same_instant).id
        for i in range(3)
    }

    seen = []
    for offset in range(3):
        users, _ = list_all(session, limit=1, offset=offset)
        seen.extend(u.id for u in users)

    assert len(seen) == 3
    assert set(seen) == created


def test_list_users_orders_newest_first(session: Session):
    old = make_user(
        session,
        "old@example.com",
        "Old",
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    new = make_user(
        session,
        "new@example.com",
        "New",
        created_at=datetime(2026, 6, 1, tzinfo=timezone.utc),
    )

    users, _ = list_all(session)

    assert [u.id for u in users] == [new.id, old.id]


def test_list_users_offset_beyond_total_returns_empty_with_total(session: Session):
    make_user(session, "a@example.com", "A")
    make_user(session, "b@example.com", "B")

    users, total = list_all(session, offset=10)

    assert users == []
    assert total == 2
