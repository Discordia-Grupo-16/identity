from pydantic import BaseModel, EmailStr


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetAccepted(BaseModel):
    message: str


class PasswordResetAcceptedEnvelope(BaseModel):
    data: PasswordResetAccepted
