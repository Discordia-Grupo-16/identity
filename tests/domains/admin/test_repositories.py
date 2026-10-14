import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlmodel import Session

from app.domains.admin.repositories import AdminUserRepository, escape_like
from app.domains.sessions.models import UserSession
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


def make_session(
    session: Session, user: User, jti: str, *, revoked: bool = False
) -> UserSession:
    user_session = UserSession(
        user_id=user.id,
        access_token_jti=jti,
        refresh_token_hash=f"h-{jti}",
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
        is_revoked=revoked,
    )
    session.add(user_session)
    session.commit()
    session.refresh(user_session)
    return user_session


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


def test_suspend_sets_suspended_at_and_revokes_active_sessions(session: Session):
    user = make_user(session, "a@example.com", "A")
    first = make_session(session, user, "jti-1")
    second = make_session(session, user, "jti-2")
    already_revoked = make_session(session, user, "jti-old", revoked=True)

    jtis = AdminUserRepository(session).suspend(user.id, datetime.now(timezone.utc))

    # The already revoked session is not reported: its jti was denylisted back then.
    assert sorted(jtis or []) == ["jti-1", "jti-2"]
    for s in (user, first, second, already_revoked):
        session.refresh(s)
    assert user.suspended_at is not None
    assert [first.is_revoked, second.is_revoked, already_revoked.is_revoked] == [
        True,
        True,
        True,
    ]
    assert first.revoked_at is not None and second.revoked_at is not None


def test_suspend_without_sessions_returns_empty_list(session: Session):
    user = make_user(session, "a@example.com", "A")

    jtis = AdminUserRepository(session).suspend(user.id, datetime.now(timezone.utc))

    assert jtis == []
    session.refresh(user)
    assert user.suspended_at is not None


def test_suspend_already_suspended_returns_none_and_touches_nothing(session: Session):
    user = make_user(session, "a@example.com", "A", suspended=True)
    live = make_session(session, user, "jti-1")
    session.refresh(user)
    suspended_at = user.suspended_at

    result = AdminUserRepository(session).suspend(
        user.id, datetime.now(timezone.utc)
    )

    assert result is None
    session.refresh(user)
    session.refresh(live)
    assert user.suspended_at == suspended_at
    assert live.is_revoked is False


def test_suspend_unknown_user_returns_none(session: Session):
    assert (
        AdminUserRepository(session).suspend(uuid.uuid4(), datetime.now(timezone.utc))
        is None
    )


def test_suspend_twice_only_the_first_wins(session: Session):
    user = make_user(session, "a@example.com", "A")
    make_session(session, user, "jti-1")
    repository = AdminUserRepository(session)

    first = repository.suspend(user.id, datetime.now(timezone.utc))
    second = repository.suspend(user.id, datetime.now(timezone.utc))

    assert first == ["jti-1"]
    assert second is None


def test_reactivate_clears_suspended_at(session: Session):
    user = make_user(session, "a@example.com", "A", suspended=True)
    revoked = make_session(session, user, "jti-1", revoked=True)

    result = AdminUserRepository(session).reactivate(user.id)

    assert result is True
    session.refresh(user)
    session.refresh(revoked)
    assert user.suspended_at is None
    # Reactivating never un-revokes sessions: the user logs in again.
    assert revoked.is_revoked is True


def test_reactivate_active_user_returns_false(session: Session):
    user = make_user(session, "a@example.com", "A")

    assert AdminUserRepository(session).reactivate(user.id) is False
    session.refresh(user)
    assert user.suspended_at is None


def test_reactivate_unknown_user_returns_false(session: Session):
    assert AdminUserRepository(session).reactivate(uuid.uuid4()) is False


def test_reactivate_twice_only_the_first_wins(session: Session):
    user = make_user(session, "a@example.com", "A", suspended=True)
    repository = AdminUserRepository(session)

    first = repository.reactivate(user.id)
    second = repository.reactivate(user.id)

    assert first is True
    assert second is False
