from typing import Literal, Self

from pydantic import BaseModel, EmailStr, Field, model_validator

from app.domains.users.schemas import AuthResult, UserResponse


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class GoogleLoginRequest(BaseModel):
    idToken: str = Field(min_length=1)


class RefreshSessionRequest(BaseModel):
    refreshToken: str


class MfaChallenge(BaseModel):
    """Answer of `POST /sessions` when the account has 2FA: the session comes after the code."""

    mfaRequired: Literal[True] = True
    mfaToken: str


class SessionResponse(BaseModel):
    data: AuthResult | MfaChallenge


class MfaLoginRequest(BaseModel):
    mfaToken: str
    code: str | None = Field(default=None, pattern=r"^\d{6}$")
    recoveryCode: str | None = Field(default=None, pattern=r"^[a-z0-9]{4}-[a-z0-9]{4}$")

    @model_validator(mode="after")
    def exactly_one_code(self) -> Self:
        if (self.code is None) == (self.recoveryCode is None):
            raise ValueError("Mandá exactamente uno de code y recoveryCode.")
        return self


class MfaLoginResult(AuthResult):
    recoveryCodesRemaining: int | None = None


class MfaLoginResponse(BaseModel):
    data: MfaLoginResult


__all__ = [
    "AuthResult",
    "GoogleLoginRequest",
    "LoginRequest",
    "MfaChallenge",
    "MfaLoginRequest",
    "MfaLoginResponse",
    "MfaLoginResult",
    "RefreshSessionRequest",
    "SessionResponse",
    "UserResponse",
]
