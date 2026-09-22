from pydantic import BaseModel, EmailStr

from app.domains.users.schemas import AuthResult, UserResponse


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class RefreshSessionRequest(BaseModel):
    refreshToken: str


class SessionResponse(BaseModel):
    data: AuthResult


__all__ = [
    "AuthResult",
    "LoginRequest",
    "RefreshSessionRequest",
    "SessionResponse",
    "UserResponse",
]
