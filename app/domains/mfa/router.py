import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.core.database import SessionDep
from app.core.dependencies import get_current_user
from app.core.error import problem_response_spec
from app.domains.mfa.repositories import MfaRepository
from app.domains.mfa.schemas import (
    MfaEnableRequest,
    MfaRecoveryCodesEnvelope,
    MfaSetupEnvelope,
)
from app.domains.mfa.services import MfaService
from app.domains.users.repositories import UserRepository

router = APIRouter(prefix="/users/me/mfa", tags=["Two-factor authentication"])


def get_mfa_service(session: SessionDep) -> MfaService:
    return MfaService(MfaRepository(session), UserRepository(session))


MfaServiceDep = Annotated[MfaService, Depends(get_mfa_service)]
CurrentUserDep = Annotated[uuid.UUID, Depends(get_current_user)]


@router.post(
    "/setup",
    response_model=MfaSetupEnvelope,
    operation_id="setupMfa",
    summary="Empezar a activar el segundo factor",
    description=(
        "CA1. Genera el secreto TOTP, lo guarda cifrado y todavía sin activar, y "
        "devuelve el `otpauthUri` para que el cliente dibuje el QR. Llamarlo de "
        "nuevo reemplaza el secreto pendiente."
    ),
    responses={
        status.HTTP_409_CONFLICT: problem_response_spec(
            "La autenticación de dos factores ya está activada"
        )
    },
)
def setup_mfa(service: MfaServiceDep, current_user: CurrentUserDep) -> MfaSetupEnvelope:
    return MfaSetupEnvelope(data=service.setup(current_user))


@router.post(
    "/enable",
    response_model=MfaRecoveryCodesEnvelope,
    operation_id="enableMfa",
    summary="Confirmar el código y activar el segundo factor",
    description=(
        "CA1. Verifica el primer código de la app autenticadora, activa el 2FA y "
        "devuelve 10 códigos de recuperación de un solo uso. Es la única vez que "
        "se muestran."
    ),
    responses={
        status.HTTP_400_BAD_REQUEST: problem_response_spec("El código no es válido"),
        status.HTTP_409_CONFLICT: problem_response_spec(
            "No hay una configuración pendiente, o el 2FA ya está activado"
        ),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "El código no tiene 6 dígitos"
        ),
    },
)
def enable_mfa(
    body: MfaEnableRequest, service: MfaServiceDep, current_user: CurrentUserDep
) -> MfaRecoveryCodesEnvelope:
    return MfaRecoveryCodesEnvelope(data=service.enable(current_user, body.code))
