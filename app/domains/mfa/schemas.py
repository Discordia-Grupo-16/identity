from pydantic import BaseModel, Field


class MfaSetup(BaseModel):
    secret: str
    otpauthUri: str


class MfaSetupEnvelope(BaseModel):
    data: MfaSetup


class MfaEnableRequest(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class MfaRecoveryCodes(BaseModel):
    recoveryCodes: list[str]


class MfaRecoveryCodesEnvelope(BaseModel):
    data: MfaRecoveryCodes


class MfaDisableRequest(BaseModel):
    password: str
