import hashlib
import time
from datetime import datetime, timezone

import pyotp
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.domains.mfa.models import MfaRecoveryCode, UserMfa
from app.domains.sessions.models import UserSession
from app.domains.users.models import User

from .test_enrollment import ENABLE, SETUP, create_user, headers

LOGIN = "/sessions"
LOGIN_MFA = "/sessions/mfa"
RECOVERY = "/users/me/mfa/recovery-codes"
DISABLE = "/users/me/mfa/disable"
PASSWORD = "Passw0rdOk"
STEP = 30


def activate(client: TestClient, user: User) -> tuple[str, list[str]]:
    """Turn 2FA on through the API. Returns the secret and the recovery codes."""
    secret = client.post(SETUP, headers=headers(user)).json()["data"]["secret"]
    response = client.post(
        ENABLE, headers=headers(user), json={"code": pyotp.TOTP(secret).now()}
    )
    return secret, response.json()["data"]["recoveryCodes"]


def first_step(client: TestClient, user: User) -> str:
    """Password step of a 2FA login: returns the `mfaToken`."""
    response = client.post(LOGIN, json={"email": user.email, "password": PASSWORD})
    assert response.status_code == 200
    return response.json()["data"]["mfaToken"]


def code_at(secret: str, offset_steps: int = 0) -> str:
    return pyotp.TOTP(secret).at(time.time() + offset_steps * STEP)


def second_step(client: TestClient, token: str, **code: str):
    return client.post(LOGIN_MFA, json={"mfaToken": token, **code})


def sessions_of(session: Session, user: User) -> list[UserSession]:
    session.expire_all()
    return list(
        session.exec(select(UserSession).where(UserSession.user_id == user.id)).all()
    )


# --- POST /sessions ---------------------------------------------------------


def test_login_without_2fa_still_returns_the_session(
    client: TestClient, session: Session
):
    user = create_user(session)

    response = client.post(LOGIN, json={"email": user.email, "password": PASSWORD})

    data = response.json()["data"]
    assert response.status_code == 200
    assert data["accessToken"]
    assert "mfaRequired" not in data


def test_login_with_2fa_asks_for_the_code_and_opens_no_session(
    client: TestClient, session: Session, fake_redis
):
    user = create_user(session)
    activate(client, user)

    response = client.post(LOGIN, json={"email": user.email, "password": PASSWORD})

    data = response.json()["data"]
    assert response.status_code == 200
    assert data["mfaRequired"] is True
    assert "accessToken" not in data and "refreshToken" not in data
    assert sessions_of(session, user) == []
    # Only the hash of the token is in Redis, never the token itself.
    digest = hashlib.sha256(data["mfaToken"].encode()).hexdigest()
    assert fake_redis.values[f"mfa:{digest}"] == str(user.id)
    assert fake_redis.ttls[f"mfa:{digest}"] == 300
    assert data["mfaToken"] not in "".join(fake_redis.values)


def test_a_wrong_password_with_2fa_gets_no_challenge(
    client: TestClient, session: Session
):
    user = create_user(session)
    activate(client, user)

    response = client.post(LOGIN, json={"email": user.email, "password": "Wrong123Pw"})

    assert response.status_code == 401
    assert "mfaToken" not in response.text


def test_a_pending_setup_does_not_make_the_login_ask_for_a_code(
    client: TestClient, session: Session
):
    user = create_user(session)
    client.post(SETUP, headers=headers(user))

    response = client.post(LOGIN, json={"email": user.email, "password": PASSWORD})

    assert "accessToken" in response.json()["data"]


# --- POST /sessions/mfa: TOTP ------------------------------------------------


def test_a_valid_code_opens_the_session(client: TestClient, session: Session):
    user = create_user(session)
    secret, _ = activate(client, user)
    token = first_step(client, user)

    response = second_step(client, token, code=code_at(secret))

    data = response.json()["data"]
    assert response.status_code == 200
    assert data["accessToken"] and data["refreshToken"]
    assert data["user"]["email"] == user.email
    assert "recoveryCodesRemaining" not in data
    assert len(sessions_of(session, user)) == 1


def test_the_token_works_once(client: TestClient, session: Session):
    user = create_user(session)
    secret, _ = activate(client, user)
    token = first_step(client, user)
    second_step(client, token, code=code_at(secret))

    again = second_step(client, token, code=code_at(secret, 1))

    assert again.status_code == 401
    assert again.json()["detail"] == "La verificación venció. Volvé a iniciar sesión."
    assert len(sessions_of(session, user)) == 1


def test_a_wrong_code_is_a_401_and_keeps_the_token_alive(
    client: TestClient, session: Session
):
    user = create_user(session)
    secret, _ = activate(client, user)
    token = first_step(client, user)
    wrong = "000000" if code_at(secret) != "000000" else "111111"

    response = second_step(client, token, code=wrong)

    assert response.status_code == 401
    assert response.json()["detail"] == "El código no es válido."
    assert second_step(client, token, code=code_at(secret)).status_code == 200


def test_the_fifth_wrong_code_kills_the_token(client: TestClient, session: Session):
    user = create_user(session)
    secret, _ = activate(client, user)
    token = first_step(client, user)
    wrong = "000000" if code_at(secret) != "000000" else "111111"

    for _ in range(5):
        response = second_step(client, token, code=wrong)
        assert response.json()["detail"] == "El código no es válido."

    # Even the right code is useless now: the user has to log in again.
    late = second_step(client, token, code=code_at(secret))
    assert late.status_code == 401
    assert late.json()["detail"] == "La verificación venció. Volvé a iniciar sesión."
    assert sessions_of(session, user) == []


def test_an_accepted_code_cannot_be_replayed(client: TestClient, session: Session):
    user = create_user(session)
    secret, _ = activate(client, user)
    code = code_at(secret)
    assert second_step(client, first_step(client, user), code=code).status_code == 200

    replay = second_step(client, first_step(client, user), code=code)

    assert replay.status_code == 401
    assert replay.json()["detail"] == "El código no es válido."


def test_a_code_from_an_older_step_is_refused_after_a_newer_one(
    client: TestClient, session: Session
):
    user = create_user(session)
    secret, _ = activate(client, user)
    older = code_at(secret, 0)
    newer = code_at(secret, 1)
    assert second_step(client, first_step(client, user), code=newer).status_code == 200

    response = second_step(client, first_step(client, user), code=older)

    assert response.status_code == 401
    assert response.json()["detail"] == "El código no es válido."


def test_a_code_one_step_ahead_is_tolerated(client: TestClient, session: Session):
    user = create_user(session)
    secret, _ = activate(client, user)

    response = second_step(client, first_step(client, user), code=code_at(secret, 1))

    assert response.status_code == 200


def test_a_code_far_from_now_is_refused(client: TestClient, session: Session):
    user = create_user(session)
    secret, _ = activate(client, user)

    response = second_step(client, first_step(client, user), code=code_at(secret, 3))

    assert response.status_code == 401


def test_an_unknown_or_expired_token_is_a_401(client: TestClient, session: Session):
    user = create_user(session)
    secret, _ = activate(client, user)

    response = second_step(client, "not-a-real-token", code=code_at(secret))

    assert response.status_code == 401
    assert (
        response.json()["detail"] == "La verificación venció. Volvé a iniciar sesión."
    )


def test_a_suspension_between_the_two_steps_is_a_403(
    client: TestClient, session: Session
):
    user = create_user(session)
    secret, _ = activate(client, user)
    token = first_step(client, user)
    session.expire_all()
    db_user = session.get(User, user.id)
    assert db_user is not None
    db_user.suspended_at = datetime.now(timezone.utc)
    session.add(db_user)
    session.commit()

    response = second_step(client, token, code=code_at(secret))

    assert response.status_code == 403
    assert sessions_of(session, user) == []
    # The token is gone: suspending is not a way to keep a challenge open.
    assert second_step(client, token, code=code_at(secret, 1)).status_code == 401


def test_disabling_2fa_between_the_steps_voids_the_challenge(
    client: TestClient, session: Session
):
    user = create_user(session)
    secret, _ = activate(client, user)
    token = first_step(client, user)
    other_browser = client.post(
        DISABLE, headers=headers(user), json={"password": PASSWORD}
    )
    assert other_browser.status_code == 204

    response = second_step(client, token, code=code_at(secret))

    assert response.status_code == 401
    assert sessions_of(session, user) == []


# --- POST /sessions/mfa: recovery codes ---------------------------------------


def test_a_recovery_code_opens_the_session_and_counts_what_is_left(
    client: TestClient, session: Session
):
    user = create_user(session)
    _, recovery = activate(client, user)

    response = second_step(client, first_step(client, user), recoveryCode=recovery[0])

    data = response.json()["data"]
    assert response.status_code == 200
    assert data["accessToken"]
    assert data["recoveryCodesRemaining"] == 9
    session.expire_all()
    used = session.exec(
        select(MfaRecoveryCode).where(MfaRecoveryCode.used_at.is_not(None))  # type: ignore[union-attr]
    ).all()
    assert len(used) == 1


def test_a_recovery_code_works_only_once(client: TestClient, session: Session):
    user = create_user(session)
    _, recovery = activate(client, user)
    assert (
        second_step(
            client, first_step(client, user), recoveryCode=recovery[0]
        ).status_code
        == 200
    )

    again = second_step(client, first_step(client, user), recoveryCode=recovery[0])

    assert again.status_code == 401
    assert again.json()["detail"] == "El código no es válido."
    other = second_step(client, first_step(client, user), recoveryCode=recovery[1])
    assert other.json()["data"]["recoveryCodesRemaining"] == 8


def test_a_wrong_recovery_code_counts_as_an_attempt(
    client: TestClient, session: Session
):
    user = create_user(session)
    activate(client, user)
    token = first_step(client, user)

    for _ in range(5):
        second_step(client, token, recoveryCode="aaaa-bbbb")

    late = second_step(client, token, recoveryCode="aaaa-bbbb")
    assert late.json()["detail"] == "La verificación venció. Volvé a iniciar sesión."


# --- POST /sessions/mfa: request validation -----------------------------------


def test_the_body_needs_exactly_one_of_code_and_recovery_code(
    client: TestClient, session: Session
):
    user = create_user(session)
    secret, recovery = activate(client, user)
    token = first_step(client, user)

    both = second_step(client, token, code=code_at(secret), recoveryCode=recovery[0])
    neither = second_step(client, token)
    short = second_step(client, token, code="12345")
    shape = second_step(client, token, recoveryCode="ABCD1234")
    no_token = client.post(LOGIN_MFA, json={"code": code_at(secret)})

    assert [r.status_code for r in (both, neither, short, shape, no_token)] == [422] * 5
    # None of these spent an attempt or the token.
    assert second_step(client, token, code=code_at(secret)).status_code == 200


# --- POST /users/me/mfa/recovery-codes ------------------------------------------


def test_regenerating_replaces_the_whole_list(client: TestClient, session: Session):
    user = create_user(session)
    secret, old = activate(client, user)

    response = client.post(
        RECOVERY, headers=headers(user), json={"code": pyotp.TOTP(secret).now()}
    )

    new = response.json()["data"]["recoveryCodes"]
    assert response.status_code == 200
    assert len(new) == 10 and not set(new) & set(old)
    session.expire_all()
    assert len(session.exec(select(MfaRecoveryCode)).all()) == 10
    stale = second_step(client, first_step(client, user), recoveryCode=old[0])
    assert stale.status_code == 401
    fresh = second_step(client, first_step(client, user), recoveryCode=new[0])
    assert fresh.status_code == 200


def test_regenerating_with_a_wrong_code_is_a_400_and_changes_nothing(
    client: TestClient, session: Session
):
    user = create_user(session)
    secret, old = activate(client, user)
    wrong = "000000" if pyotp.TOTP(secret).now() != "000000" else "111111"

    response = client.post(RECOVERY, headers=headers(user), json={"code": wrong})

    assert response.status_code == 400
    ok = second_step(client, first_step(client, user), recoveryCode=old[0])
    assert ok.status_code == 200


def test_regenerating_needs_2fa_active(client: TestClient, session: Session):
    user = create_user(session)

    response = client.post(RECOVERY, headers=headers(user), json={"code": "123456"})

    assert response.status_code == 409


# --- POST /users/me/mfa/disable ----------------------------------------------


def test_disable_deletes_the_secret_and_the_codes(client: TestClient, session: Session):
    user = create_user(session)
    activate(client, user)

    response = client.post(DISABLE, headers=headers(user), json={"password": PASSWORD})

    assert response.status_code == 204
    session.expire_all()
    assert session.exec(select(UserMfa)).all() == []
    assert session.exec(select(MfaRecoveryCode)).all() == []
    login = client.post(LOGIN, json={"email": user.email, "password": PASSWORD})
    assert "accessToken" in login.json()["data"]


def test_disable_with_a_wrong_password_is_a_401_and_keeps_2fa(
    client: TestClient, session: Session
):
    user = create_user(session)
    activate(client, user)

    response = client.post(
        DISABLE, headers=headers(user), json={"password": "Wrong123Pw"}
    )

    assert response.status_code == 401
    session.expire_all()
    assert len(session.exec(select(UserMfa)).all()) == 1


def test_disable_limits_wrong_passwords_per_account(
    client: TestClient, session: Session
):
    user = create_user(session)
    activate(client, user)

    for _ in range(5):
        wrong = client.post(
            DISABLE, headers=headers(user), json={"password": "Wrong123Pw"}
        )
        assert wrong.status_code == 401

    blocked = client.post(DISABLE, headers=headers(user), json={"password": PASSWORD})
    assert blocked.status_code == 429
    session.expire_all()
    assert len(session.exec(select(UserMfa)).all()) == 1


def test_a_right_password_clears_the_disable_counter(
    client: TestClient, session: Session, fake_redis
):
    user = create_user(session)
    activate(client, user)
    client.post(DISABLE, headers=headers(user), json={"password": "Wrong123Pw"})
    assert [k for k in fake_redis.values if k.startswith("ratelimit:")]

    client.post(DISABLE, headers=headers(user), json={"password": PASSWORD})

    assert not [k for k in fake_redis.values if k.startswith("ratelimit:")]


def test_disable_without_2fa_is_a_conflict(client: TestClient, session: Session):
    user = create_user(session)

    response = client.post(DISABLE, headers=headers(user), json={"password": PASSWORD})

    assert response.status_code == 409
