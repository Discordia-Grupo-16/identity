import re
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import pyotp
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core.crypto import decrypt_secret
from app.core.security import get_password_hash, verify_password
from app.domains.mfa.models import MfaRecoveryCode, UserMfa
from app.domains.users.models import User

SETUP = "/users/me/mfa/setup"
ENABLE = "/users/me/mfa/enable"
CODE_FORMAT = re.compile(r"^[a-hj-km-np-z2-9]{4}-[a-hj-km-np-z2-9]{4}$")


def create_user(session: Session, email: str = "ana@example.com") -> User:
    user = User(
        email=email, name="Ana", hashed_password=get_password_hash("Passw0rdOk")
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def headers(user: User) -> dict[str, str]:
    return {"X-User-Id": str(user.id)}


def stored(session: Session, user: User) -> UserMfa | None:
    session.expire_all()
    return session.get(UserMfa, user.id)


def test_setup_returns_the_secret_and_a_discordia_uri(
    client: TestClient, session: Session
):
    user = create_user(session)

    response = client.post(SETUP, headers=headers(user))

    assert response.status_code == 200
    data = response.json()["data"]
    uri = urlsplit(data["otpauthUri"])
    assert uri.scheme == "otpauth"
    assert uri.netloc == "totp"
    assert parse_qs(uri.query)["issuer"] == ["Discordia"]
    assert parse_qs(uri.query)["secret"] == [data["secret"]]
    assert "ana%40example.com" in uri.path or "ana@example.com" in uri.path


def test_setup_stores_the_secret_encrypted_and_inactive(
    client: TestClient, session: Session
):
    user = create_user(session)

    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]

    row = stored(session, user)
    assert row is not None
    assert row.enabled_at is None
    assert secret not in row.secret_encrypted
    assert decrypt_secret(row.secret_encrypted) == secret


def test_setup_again_replaces_the_pending_secret(client: TestClient, session: Session):
    user = create_user(session)

    first = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]
    second = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]

    assert first != second
    row = stored(session, user)
    assert row is not None
    assert decrypt_secret(row.secret_encrypted) == second
    assert len(session.exec(select(UserMfa)).all()) == 1


def test_setup_with_2fa_active_is_a_conflict(client: TestClient, session: Session):
    user = create_user(session)
    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]
    client.post(ENABLE, headers=headers(user), json={"code": pyotp.TOTP(secret).now()})

    response = client.post(SETUP, headers=headers(user))

    assert response.status_code == 409
    row = stored(session, user)
    assert row is not None
    assert decrypt_secret(row.secret_encrypted) == secret


def test_setup_for_an_unknown_user_is_404(client: TestClient):
    response = client.post(SETUP, headers={"X-User-Id": str(uuid.uuid4())})

    assert response.status_code == 404


def test_setup_needs_the_identity_header(client: TestClient):
    assert client.post(SETUP).status_code == 422


def test_enable_with_the_right_code_activates_2fa(client: TestClient, session: Session):
    user = create_user(session)
    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]

    response = client.post(
        ENABLE, headers=headers(user), json={"code": pyotp.TOTP(secret).now()}
    )

    assert response.status_code == 200
    row = stored(session, user)
    assert row is not None
    assert row.enabled_at is not None


def test_enable_returns_ten_distinct_well_formed_recovery_codes(
    client: TestClient, session: Session
):
    user = create_user(session)
    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]

    codes = client.post(
        ENABLE, headers=headers(user), json={"code": pyotp.TOTP(secret).now()}
    ).json()["data"]["recoveryCodes"]

    assert len(codes) == 10
    assert len(set(codes)) == 10
    assert all(CODE_FORMAT.match(code) for code in codes)


def test_recovery_codes_are_stored_hashed(client: TestClient, session: Session):
    user = create_user(session)
    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]
    codes = client.post(
        ENABLE, headers=headers(user), json={"code": pyotp.TOTP(secret).now()}
    ).json()["data"]["recoveryCodes"]

    rows = session.exec(select(MfaRecoveryCode)).all()

    assert len(rows) == 10
    hashes = {row.code_hash for row in rows}
    assert not hashes & set(codes)
    assert all(row.used_at is None for row in rows)
    for code in codes:
        assert any(verify_password(code, hashed) for hashed in hashes)


def test_enable_with_a_wrong_code_is_400_and_leaves_2fa_off(
    client: TestClient, session: Session
):
    user = create_user(session)
    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]
    wrong = "000000" if pyotp.TOTP(secret).now() != "000000" else "111111"

    response = client.post(ENABLE, headers=headers(user), json={"code": wrong})

    assert response.status_code == 400
    assert response.json()["detail"] == "El código no es válido."
    row = stored(session, user)
    assert row is not None
    assert row.enabled_at is None
    assert session.exec(select(MfaRecoveryCode)).all() == []


def test_enable_accepts_the_code_of_the_previous_step(
    client: TestClient, session: Session
):
    """valid_window=1 tolerates a phone clock that is up to 30 seconds behind."""
    user = create_user(session)
    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]
    previous = pyotp.TOTP(secret).at(time.time() - 30)

    response = client.post(ENABLE, headers=headers(user), json={"code": previous})

    assert response.status_code == 200


def test_enable_without_setup_is_a_conflict(client: TestClient, session: Session):
    user = create_user(session)

    response = client.post(ENABLE, headers=headers(user), json={"code": "123456"})

    assert response.status_code == 409


def test_enable_twice_is_a_conflict(client: TestClient, session: Session):
    user = create_user(session)
    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]
    body = {"code": pyotp.TOTP(secret).now()}
    client.post(ENABLE, headers=headers(user), json=body)

    response = client.post(ENABLE, headers=headers(user), json=body)

    assert response.status_code == 409
    assert len(session.exec(select(MfaRecoveryCode)).all()) == 10


def test_enable_rejects_a_code_that_is_not_six_digits(
    client: TestClient, session: Session
):
    user = create_user(session)
    client.post(SETUP, headers=headers(user))

    for bad in ("12345", "1234567", "abcdef", ""):
        response = client.post(ENABLE, headers=headers(user), json={"code": bad})
        assert response.status_code == 422
