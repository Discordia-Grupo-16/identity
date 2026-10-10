import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError
from sqlmodel import Session

from app.commands import staff as staff_command
from app.commands.staff import create_staff, grant_staff, main
from app.core.security import decode_token, get_password_hash, verify_password
from app.domains.users.models import User
from app.domains.users.repositories import UserRepository


def make_user(
    session: Session, email: str = "ana@example.com", role: str = "user"
) -> User:
    return UserRepository(session).create(
        User(
            email=email,
            name="Ana",
            hashed_password=get_password_hash("ValidPassword123"),
            role=role,
        )
    )


def test_grant_promotes_user_to_staff(session: Session) -> None:
    user = make_user(session)

    message = grant_staff(session, "ana@example.com")

    session.refresh(user)
    assert user.role == "staff"
    assert "promovido" in message


def test_grant_on_staff_changes_nothing(session: Session) -> None:
    user = make_user(session, role="staff")

    message = grant_staff(session, "ana@example.com")

    session.refresh(user)
    assert user.role == "staff"
    assert "ya era staff" in message


def test_grant_unknown_email_raises_lookup_error(session: Session) -> None:
    with pytest.raises(LookupError):
        grant_staff(session, "nobody@example.com")


def test_grant_normalizes_email_like_login(session: Session) -> None:
    user = make_user(session, email="ana@example.com")

    grant_staff(session, "  Ana@Example.COM ")

    session.refresh(user)
    assert user.role == "staff"


def test_create_makes_staff_with_verifiable_password(session: Session) -> None:
    message = create_staff(session, "staff@example.com", "Staff", "StaffPassword123")

    user = UserRepository(session).get_by_email("staff@example.com")
    assert user is not None
    assert user.role == "staff"
    assert user.name == "Staff"
    assert verify_password("StaffPassword123", user.hashed_password)
    assert "creado" in message


def test_create_on_existing_email_promotes_and_keeps_hash(session: Session) -> None:
    user = make_user(session)
    original_hash = user.hashed_password

    message = create_staff(session, "ana@example.com", "Ana", "OtherPassword456")

    session.refresh(user)
    assert user.role == "staff"
    assert user.hashed_password == original_hash
    assert "La contraseña y el nombre no se modificaron." in message


def test_create_with_weak_password_raises_validation_error(session: Session) -> None:
    with pytest.raises(ValidationError):
        create_staff(session, "staff@example.com", "Staff", "weak")

    assert UserRepository(session).get_by_email("staff@example.com") is None


def test_create_normalizes_email(session: Session) -> None:
    create_staff(session, "  Staff@Example.COM ", "Staff", "StaffPassword123")

    assert UserRepository(session).get_by_email("staff@example.com") is not None


@pytest.fixture
def use_test_db(session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point main() at the test database instead of the real engine."""
    monkeypatch.setattr(staff_command, "engine", session.get_bind())


def test_main_grant_unknown_email_exits_1(
    use_test_db: None, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["grant", "--email", "nobody@example.com"]) == 1
    assert "nobody@example.com" in capsys.readouterr().err


def test_main_grant_success_exits_0_and_warns_about_next_login(
    session: Session, use_test_db: None, capsys: pytest.CaptureFixture[str]
) -> None:
    user = make_user(session)

    assert main(["grant", "--email", "ana@example.com"]) == 0

    session.refresh(user)
    assert user.role == "staff"
    assert "El rol se aplica en el próximo login." in capsys.readouterr().out


def test_main_create_without_password_env_exits_1(
    use_test_db: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("STAFF_PASSWORD", raising=False)

    assert main(["create", "--email", "staff@example.com", "--name", "Staff"]) == 1
    assert "STAFF_PASSWORD" in capsys.readouterr().err


def test_main_create_existing_user_without_password_env_promotes_and_exits_0(
    session: Session,
    use_test_db: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    user = make_user(session)
    original_hash = user.hashed_password
    monkeypatch.delenv("STAFF_PASSWORD", raising=False)

    assert main(["create", "--email", "ana@example.com", "--name", "Other"]) == 0

    session.refresh(user)
    assert user.role == "staff"
    assert user.hashed_password == original_hash
    assert user.name == "Ana"
    out = capsys.readouterr().out
    assert "La contraseña y el nombre no se modificaron." in out
    assert "El rol se aplica en el próximo login." in out


def test_main_create_with_empty_password_env_exits_1(
    session: Session,
    use_test_db: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("STAFF_PASSWORD", "")

    assert main(["create", "--email", "staff@example.com", "--name", "Staff"]) == 1
    assert "STAFF_PASSWORD" in capsys.readouterr().err
    assert UserRepository(session).get_by_email("staff@example.com") is None


@pytest.mark.parametrize(
    ("password", "expected_in_stderr"),
    [
        ("weak", "password"),  # too short: the message must name the field
        ("weakpassword", "contraseña"),  # long enough but fails the strength policy
    ],
)
def test_main_create_with_invalid_password_exits_1(
    use_test_db: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    password: str,
    expected_in_stderr: str,
) -> None:
    monkeypatch.setenv("STAFF_PASSWORD", password)

    assert main(["create", "--email", "staff@example.com", "--name", "Staff"]) == 1
    assert expected_in_stderr in capsys.readouterr().err


def test_main_database_error_exits_1_without_traceback_or_sql(
    use_test_db: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class BrokenSession:
        def __init__(self, _bind: object) -> None: ...

        def __enter__(self) -> "BrokenSession":
            return self

        def __exit__(self, *_exc: object) -> None: ...

        def exec(self, *_args: object, **_kwargs: object) -> None:
            raise OperationalError(
                "INSERT INTO users ...",
                {"hashed_password": "SECRET-HASH"},
                Exception("connection refused"),
            )

    monkeypatch.setattr(staff_command, "Session", BrokenSession)

    assert main(["grant", "--email", "ana@example.com"]) == 1

    captured = capsys.readouterr()
    assert "Error de base de datos: connection refused" in captured.err
    assert "Traceback" not in captured.err
    assert "SECRET-HASH" not in captured.err
    assert "INSERT" not in captured.err
    assert captured.out == ""


def test_main_create_success_exits_0(
    session: Session,
    use_test_db: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("STAFF_PASSWORD", "StaffPassword123")

    assert main(["create", "--email", "staff@example.com", "--name", "Staff"]) == 0

    user = UserRepository(session).get_by_email("staff@example.com")
    assert user is not None and user.role == "staff"
    assert "El rol se aplica en el próximo login." in capsys.readouterr().out


def test_created_staff_logs_in_with_staff_role_in_jwt(
    client: TestClient, session: Session
) -> None:
    create_staff(session, "staff@example.com", "Staff", "StaffPassword123")

    response = client.post(
        "/sessions",
        json={"email": "staff@example.com", "password": "StaffPassword123"},
    )

    assert response.status_code == 200
    data = response.json()["data"]
    assert data["user"]["role"] == "staff"
    payload = decode_token(data["accessToken"])
    assert payload is not None
    assert payload["role"] == "staff"


def test_granted_user_gets_staff_role_only_on_next_login(
    client: TestClient, session: Session
) -> None:
    make_user(session)
    credentials = {"email": "ana@example.com", "password": "ValidPassword123"}

    before = client.post("/sessions", json=credentials).json()["data"]
    grant_staff(session, "ana@example.com")
    after = client.post("/sessions", json=credentials).json()["data"]

    # The old token is a snapshot of the role at issue time (B9).
    assert decode_token(before["accessToken"])["role"] == "user"
    assert decode_token(after["accessToken"])["role"] == "staff"
