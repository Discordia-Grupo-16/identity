import uuid
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlmodel import Session

from app.domains.users.models import User

STAFF_HEADERS = {"X-User-Id": str(uuid.uuid4()), "X-User-Role": "staff"}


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
