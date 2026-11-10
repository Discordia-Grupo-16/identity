from pydantic import BaseModel, EmailStr, Field, field_validator

from app.core.security import validate_password_strength


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetAccepted(BaseModel):
    message: str


class PasswordResetAcceptedEnvelope(BaseModel):
    data: PasswordResetAccepted


class PasswordResetTokenRequest(BaseModel):
    token: str = Field(min_length=1, max_length=256)


class PasswordResetConfirmRequest(BaseModel):
    token: str = Field(min_length=1, max_length=256)
    newPassword: str = Field(min_length=8)

    @field_validator("newPassword")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        return validate_password_strength(v)
