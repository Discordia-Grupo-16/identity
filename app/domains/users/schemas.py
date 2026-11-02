import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.security import validate_password_strength


class RegisterUserRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    email: EmailStr
    password: str = Field(min_length=8)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        trimmed = v.strip()
        if not trimmed:
            raise ValueError("El nombre no puede estar vacío.")
        return trimmed

    @field_validator("password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        return validate_password_strength(v)


class UserResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    name: str
    role: str
    avatarUrl: str | None = None
    bio: str | None = None
    createdAt: datetime

    model_config = ConfigDict(populate_by_name=True)


class PublicUserResponse(BaseModel):
    """Subconjunto público de User: nada de email, rol ni datos privados."""

    id: uuid.UUID
    name: str
    avatarUrl: str | None = None
    bio: str | None = None


class PublicUserResponseWrapper(BaseModel):
    data: PublicUserResponse


class PublicUsersResponseWrapper(BaseModel):
    data: list[PublicUserResponse]


class AuthResult(BaseModel):
    user: UserResponse
    accessToken: str
    refreshToken: str
    expiresIn: int


class RegisterUserResponse(BaseModel):
    data: AuthResult


class UserResponseWrapper(BaseModel):
    data: UserResponse


class UserUpdateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    bio: str = Field(max_length=240)
