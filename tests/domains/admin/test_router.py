import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlmodel import Session

from app.core.config import get_settings
from app.domains.sessions.models import UserSession
from app.domains.users.models import User

STAFF_HEADERS = {"X-User-Id": str(uuid.uuid4()), "X-User-Role": "staff"}
CORRELATION = str(uuid.uuid4())
SUSPEND_HEADERS = STAFF_HEADERS | {"X-Correlation-Id": CORRELATION}
ADMIN_USER_FIELDS = {"id", "email", "name", "role", "status", "createdAt"}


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


def make_session(session: Session, user: User, jti: str) -> UserSession:
    user_session = UserSession(
        user_id=user.id,
        access_token_jti=jti,
        refresh_token_hash=f"h-{jti}",
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    session.add(user_session)
    session.commit()
    session.refresh(user_session)
    return user_session


def suspension_url(user_id: uuid.UUID | str) -> str:
    return f"/admin/users/{user_id}/suspension"


def at(month: int) -> datetime:
    return datetime(2026, month, 1, tzinfo=timezone.utc)


def test_list_users_returns_page_with_meta(client: TestClient, session: Session):
    for month in (1, 2, 3):
        make_user(session, f"u{month}@example.com", f"U{month}", created_at=at(month))

    response = client.get("/admin/users", headers=STAFF_HEADERS)

    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == {"data", "meta"}
    assert body["meta"] == {"total": 3, "limit": 20, "offset": 0}
    assert [u["email"] for u in body["data"]] == [
        "u3@example.com",
        "u2@example.com",
        "u1@example.com",
    ]


def test_list_users_exposes_only_admin_fields(client: TestClient, session: Session):
    make_user(session, "a@example.com", "A")

    item = client.get("/admin/users", headers=STAFF_HEADERS).json()["data"][0]

    assert set(item.keys()) == {"id", "email", "name", "role", "status", "createdAt"}


def test_list_users_search_by_email_ca1(client: TestClient, session: Session):
    make_user(session, "ana.perez@example.com", "Someone")
    make_user(session, "bob@example.com", "Bob")

    response = client.get(
        "/admin/users", params={"search": "ANA.PEREZ"}, headers=STAFF_HEADERS
    )

    assert [u["email"] for u in response.json()["data"]] == ["ana.perez@example.com"]


def test_list_users_search_by_name_ca1(client: TestClient, session: Session):
    make_user(session, "a@example.com", "Ana García")
    make_user(session, "b@example.com", "Bob")

    response = client.get(
        "/admin/users", params={"search": "garc"}, headers=STAFF_HEADERS
    )

    assert [u["name"] for u in response.json()["data"]] == ["Ana García"]


def test_list_users_blank_search_is_no_filter_ca1(client: TestClient, session: Session):
    make_user(session, "a@example.com", "A")
    make_user(session, "b@example.com", "B")

    response = client.get(
        "/admin/users", params={"search": "   "}, headers=STAFF_HEADERS
    )

    assert response.status_code == 200
    assert response.json()["meta"]["total"] == 2


def test_list_users_filter_by_status_ca2(client: TestClient, session: Session):
    make_user(session, "sus@example.com", "Sus", suspended=True)
    make_user(session, "act@example.com", "Act")

    suspended = client.get(
        "/admin/users", params={"status": "suspended"}, headers=STAFF_HEADERS
    ).json()["data"]
    active = client.get(
        "/admin/users", params={"status": "active"}, headers=STAFF_HEADERS
    ).json()["data"]

    assert [(u["email"], u["status"]) for u in suspended] == [
        ("sus@example.com", "suspended")
    ]
    assert [(u["email"], u["status"]) for u in active] == [
        ("act@example.com", "active")
    ]


def test_list_users_invalid_status_returns_422(client: TestClient):
    response = client.get(
        "/admin/users", params={"status": "banned"}, headers=STAFF_HEADERS
    )

    assert response.status_code == 422


def test_list_users_pagination_limit_offset(client: TestClient, session: Session):
    for month in range(1, 6):
        make_user(session, f"u{month}@example.com", f"U{month}", created_at=at(month))

    response = client.get(
        "/admin/users", params={"limit": 2, "offset": 2}, headers=STAFF_HEADERS
    )

    body = response.json()
    assert [u["email"] for u in body["data"]] == ["u3@example.com", "u2@example.com"]
    assert body["meta"] == {"total": 5, "limit": 2, "offset": 2}


def test_list_users_rejects_out_of_range_pagination(client: TestClient):
    for params in ({"limit": 0}, {"limit": 101}, {"offset": -1}):
        response = client.get("/admin/users", params=params, headers=STAFF_HEADERS)

        assert response.status_code == 422, params
        assert response.headers["content-type"] == "application/problem+json"


def test_list_users_forbidden_for_non_staff_ca3(client: TestClient):
    response = client.get(
        "/admin/users",
        headers={"X-User-Id": str(uuid.uuid4()), "X-User-Role": "user"},
    )

    assert response.status_code == 403
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["title"] == "Acceso denegado"


def test_list_users_forbidden_without_role_header_ca3(client: TestClient):
    response = client.get("/admin/users", headers={"X-User-Id": str(uuid.uuid4())})

    assert response.status_code == 403


def test_list_users_forbidden_takes_precedence_over_validation_ca3(
    client: TestClient,
):
    response = client.get(
        "/admin/users",
        params={"limit": 1000},
        headers={"X-User-Id": str(uuid.uuid4()), "X-User-Role": "user"},
    )

    assert response.status_code == 403


def test_suspend_user_returns_suspended_admin_user_scrum81_ca1(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana")

    response = client.post(suspension_url(user.id), headers=SUSPEND_HEADERS)

    assert response.status_code == 200
    data = response.json()["data"]
    assert set(data) == ADMIN_USER_FIELDS
    assert data["id"] == str(user.id)
    assert data["status"] == "suspended"
    session.refresh(user)
    assert user.suspended_at is not None


def test_suspend_user_revokes_sessions_and_denylists_jtis_scrum81_ca2(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana")
    sessions = [
        make_session(session, user, "jti-1"),
        make_session(session, user, "jti-2"),
    ]
    ttl = get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60

    response = client.post(suspension_url(user.id), headers=SUSPEND_HEADERS)

    assert response.status_code == 200
    assert sorted(revocations.revoked) == [("jti-1", ttl), ("jti-2", ttl)]
    for user_session in sessions:
        session.refresh(user_session)
        assert user_session.is_revoked is True


def test_suspend_user_publishes_event_after_revoking_scrum81(
    client: TestClient,
    session: Session,
    publisher,
    revocations,
    call_log: list[str],
):
    user = make_user(session, "ana@example.com", "Ana")
    make_session(session, user, "jti-1")
    make_session(session, user, "jti-2")

    client.post(suspension_url(user.id), headers=SUSPEND_HEADERS)

    assert publisher.events == [
        (
            "identity.user.suspended",
            {"userId": str(user.id), "suspendedBy": STAFF_HEADERS["X-User-Id"]},
            CORRELATION,
        )
    ]
    # Contract D4 / E5: denylist first, event last.
    assert call_log == ["revoke", "revoke", "publish"]


def test_suspend_user_invalid_correlation_header_publishes_with_none(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana")

    response = client.post(
        suspension_url(user.id),
        headers=STAFF_HEADERS | {"X-Correlation-Id": "not-a-uuid"},
    )

    assert response.status_code == 200
    assert [e[2] for e in publisher.events] == [None]


def test_suspend_user_forbidden_for_non_staff_scrum81_ca3(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana")
    live = make_session(session, user, "jti-1")

    response = client.post(
        suspension_url(user.id),
        headers={"X-User-Id": str(uuid.uuid4()), "X-User-Role": "user"},
    )

    assert response.status_code == 403
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["title"] == "Acceso denegado"
    session.refresh(user)
    session.refresh(live)
    assert user.suspended_at is None
    assert live.is_revoked is False
    assert publisher.events == []
    assert revocations.revoked == []


def test_suspend_user_forbidden_without_role_header_scrum81_ca3(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana")

    response = client.post(
        suspension_url(user.id), headers={"X-User-Id": str(uuid.uuid4())}
    )

    assert response.status_code == 403
    session.refresh(user)
    assert user.suspended_at is None
    assert publisher.events == []
    assert revocations.revoked == []


def test_suspend_user_forbidden_takes_precedence_over_invalid_id(
    client: TestClient, publisher, revocations
):
    response = client.post(
        suspension_url("no-es-uuid"),
        headers={"X-User-Id": str(uuid.uuid4()), "X-User-Role": "user"},
    )

    assert response.status_code == 403


def test_suspend_user_invalid_id_returns_422_for_staff(
    client: TestClient, publisher, revocations
):
    response = client.post(suspension_url("no-es-uuid"), headers=STAFF_HEADERS)

    assert response.status_code == 422


def test_suspend_unknown_user_returns_404(client: TestClient, publisher, revocations):
    response = client.post(suspension_url(uuid.uuid4()), headers=STAFF_HEADERS)

    assert response.status_code == 404
    assert response.headers["content-type"] == "application/problem+json"
    assert publisher.events == []
    assert revocations.revoked == []


def test_suspend_staff_account_returns_403(
    client: TestClient, session: Session, publisher, revocations
):
    other_staff = make_user(session, "other@example.com", "Other")
    own = make_user(session, "own@example.com", "Own")
    other_staff.role = own.role = "staff"
    session.add(other_staff)
    session.add(own)
    session.commit()

    # A different staff target, and the caller targeting themselves.
    for target, caller_id in (
        (other_staff, STAFF_HEADERS["X-User-Id"]),
        (own, str(own.id)),
    ):
        response = client.post(
            suspension_url(target.id),
            headers={"X-User-Id": caller_id, "X-User-Role": "staff"},
        )

        assert response.status_code == 403
        assert response.json()["title"] == "Acción no permitida"
        assert (
            response.json()["detail"] == "No se puede suspender a un miembro del staff."
        )
        session.refresh(target)
        assert target.suspended_at is None
    assert publisher.events == []
    assert revocations.revoked == []


def test_suspend_already_suspended_returns_409_without_event(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana", suspended=True)

    response = client.post(suspension_url(user.id), headers=STAFF_HEADERS)

    assert response.status_code == 409
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["detail"] == "La cuenta ya está suspendida."
    assert publisher.events == []
    assert revocations.revoked == []


# End to end (SCRUM-81 CA1 / CA2): real login and sessions; only Redis and the bus are fakes.
PASSWORD = "ValidPassword123"


def register_and_login(client: TestClient, email: str) -> tuple[str, str]:
    """Returns (user id, refresh token)."""
    created = client.post(
        "/users", json={"name": "Ana", "email": email, "password": PASSWORD}
    )
    assert created.status_code == 201
    login = client.post("/sessions", json={"email": email, "password": PASSWORD})
    assert login.status_code == 200
    data = login.json()["data"]
    return data["user"]["id"], data["refreshToken"]


def test_suspended_user_cannot_login_scrum81_ca1(
    client: TestClient, publisher, revocations
):
    user_id, _ = register_and_login(client, "ana@example.com")

    suspension = client.post(suspension_url(user_id), headers=STAFF_HEADERS)
    login = client.post(
        "/sessions", json={"email": "ana@example.com", "password": PASSWORD}
    )

    assert suspension.status_code == 200
    assert login.status_code == 403
    assert login.json()["title"] == "Cuenta suspendida"


def test_suspended_user_public_profile_is_404_scrum81_ca1(
    client: TestClient, publisher, revocations
):
    user_id, _ = register_and_login(client, "ana@example.com")
    viewer = {"X-User-Id": str(uuid.uuid4())}
    assert client.get(f"/users/{user_id}", headers=viewer).status_code == 200

    client.post(suspension_url(user_id), headers=STAFF_HEADERS)

    assert client.get(f"/users/{user_id}", headers=viewer).status_code == 404
    batch = client.get("/users", params={"ids": user_id}, headers=viewer)
    assert batch.json()["data"] == []


def test_suspended_user_refresh_is_rejected_scrum81_ca2(
    client: TestClient, publisher, revocations
):
    user_id, refresh_token = register_and_login(client, "ana@example.com")

    client.post(suspension_url(user_id), headers=STAFF_HEADERS)
    response = client.post("/sessions/refresh", json={"refreshToken": refresh_token})

    assert response.status_code == 401
    assert len(revocations.revoked) == 1


def test_reactivate_user_returns_active_admin_user_scrum82_ca1(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana", suspended=True)

    response = client.delete(suspension_url(user.id), headers=SUSPEND_HEADERS)

    assert response.status_code == 200
    data = response.json()["data"]
    assert set(data) == ADMIN_USER_FIELDS
    assert data["id"] == str(user.id)
    assert data["status"] == "active"
    session.refresh(user)
    assert user.suspended_at is None
    assert publisher.events == [
        (
            "identity.user.reactivated",
            {"userId": str(user.id), "reactivatedBy": STAFF_HEADERS["X-User-Id"]},
            CORRELATION,
        )
    ]
    # Reactivating never touches the denylist.
    assert revocations.revoked == []


def test_reactivate_user_invalid_correlation_header_publishes_with_none(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana", suspended=True)

    response = client.delete(
        suspension_url(user.id),
        headers=STAFF_HEADERS | {"X-Correlation-Id": "not-a-uuid"},
    )

    assert response.status_code == 200
    assert [e[2] for e in publisher.events] == [None]


def test_reactivated_user_can_login_again_scrum82_ca1(
    client: TestClient, publisher, revocations
):
    user_id, _ = register_and_login(client, "ana@example.com")
    client.post(suspension_url(user_id), headers=STAFF_HEADERS)
    credentials = {"email": "ana@example.com", "password": PASSWORD}
    assert client.post("/sessions", json=credentials).status_code == 403

    reactivation = client.delete(suspension_url(user_id), headers=STAFF_HEADERS)
    login = client.post("/sessions", json=credentials)

    assert reactivation.status_code == 200
    assert login.status_code == 200


def test_reactivated_user_old_refresh_token_stays_revoked_scrum82(
    client: TestClient, publisher, revocations
):
    user_id, refresh_token = register_and_login(client, "ana@example.com")
    client.post(suspension_url(user_id), headers=STAFF_HEADERS)

    client.delete(suspension_url(user_id), headers=STAFF_HEADERS)
    response = client.post("/sessions/refresh", json={"refreshToken": refresh_token})

    assert response.status_code == 401


def test_reactivated_user_public_profile_is_back_scrum82_ca1(
    client: TestClient, publisher, revocations
):
    user_id, _ = register_and_login(client, "ana@example.com")
    viewer = {"X-User-Id": str(uuid.uuid4())}
    client.post(suspension_url(user_id), headers=STAFF_HEADERS)
    assert client.get(f"/users/{user_id}", headers=viewer).status_code == 404

    client.delete(suspension_url(user_id), headers=STAFF_HEADERS)

    assert client.get(f"/users/{user_id}", headers=viewer).status_code == 200
    batch = client.get("/users", params={"ids": user_id}, headers=viewer)
    assert [u["id"] for u in batch.json()["data"]] == [user_id]


def test_reactivate_forbidden_for_non_staff_scrum82_ca2(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana", suspended=True)

    response = client.delete(
        suspension_url(user.id),
        headers={"X-User-Id": str(uuid.uuid4()), "X-User-Role": "user"},
    )

    assert response.status_code == 403
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["title"] == "Acceso denegado"
    session.refresh(user)
    assert user.suspended_at is not None
    assert publisher.events == []


def test_reactivate_forbidden_without_role_header_scrum82_ca2(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana", suspended=True)

    response = client.delete(
        suspension_url(user.id), headers={"X-User-Id": str(uuid.uuid4())}
    )

    assert response.status_code == 403
    session.refresh(user)
    assert user.suspended_at is not None
    assert publisher.events == []


def test_reactivate_forbidden_takes_precedence_over_invalid_id(
    client: TestClient, publisher, revocations
):
    response = client.delete(
        suspension_url("no-es-uuid"),
        headers={"X-User-Id": str(uuid.uuid4()), "X-User-Role": "user"},
    )

    assert response.status_code == 403


def test_reactivate_user_invalid_id_returns_422_for_staff(
    client: TestClient, publisher, revocations
):
    response = client.delete(suspension_url("no-es-uuid"), headers=STAFF_HEADERS)

    assert response.status_code == 422


def test_reactivate_unknown_user_returns_404(
    client: TestClient, publisher, revocations
):
    response = client.delete(suspension_url(uuid.uuid4()), headers=STAFF_HEADERS)

    assert response.status_code == 404
    assert response.headers["content-type"] == "application/problem+json"
    assert publisher.events == []


def test_reactivate_active_user_returns_409_without_event(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana")

    response = client.delete(suspension_url(user.id), headers=STAFF_HEADERS)

    assert response.status_code == 409
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["title"] == "Cuenta no suspendida"
    assert response.json()["detail"] == "La cuenta no está suspendida."
    assert publisher.events == []


def test_reactivate_staff_account_returns_409_without_event(
    client: TestClient, session: Session, publisher, revocations
):
    staff = make_user(session, "staff@example.com", "Staff")
    staff.role = "staff"
    session.add(staff)
    session.commit()

    response = client.delete(suspension_url(staff.id), headers=STAFF_HEADERS)

    assert response.status_code == 409
    assert publisher.events == []


def test_reactivate_twice_second_returns_409_with_one_event(
    client: TestClient, session: Session, publisher, revocations
):
    user = make_user(session, "ana@example.com", "Ana", suspended=True)

    first = client.delete(suspension_url(user.id), headers=STAFF_HEADERS)
    second = client.delete(suspension_url(user.id), headers=STAFF_HEADERS)

    assert (first.status_code, second.status_code) == (200, 409)
    assert len(publisher.events) == 1
