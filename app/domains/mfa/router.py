import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Response, status

from app.core.database import SessionDep
from app.core.dependencies import get_current_user
from app.core.error import problem_response_spec
from app.domains.mfa.repositories import MfaRepository
from app.domains.mfa.schemas import (
    MfaDisableRequest,
    MfaEnableRequest,
    MfaRecoveryCodesEnvelope,
    MfaSetupEnvelope,
)
from app.domains.mfa.services import MfaService
from app.domains.users.repositories import UserRepository
from app.integrations.redis import AttemptLimiter, get_attempt_limiter

router = APIRouter(prefix="/users/me/mfa", tags=["Two-factor authentication"])


def get_mfa_service(
    session: SessionDep,
    attempt_limiter: Annotated[AttemptLimiter, Depends(get_attempt_limiter)],
) -> MfaService:
    return MfaService(MfaRepository(session), UserRepository(session), attempt_limiter)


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
        status.HTTP_400_BAD_REQUEST: problem_response_spec(
            "El código no es válido, o no hay una activación pendiente"
        ),
        status.HTTP_409_CONFLICT: problem_response_spec("El 2FA ya está activado"),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "El código no tiene 6 dígitos"
        ),
    },
)
def enable_mfa(
    body: MfaEnableRequest, service: MfaServiceDep, current_user: CurrentUserDep
) -> MfaRecoveryCodesEnvelope:
    return MfaRecoveryCodesEnvelope(data=service.enable(current_user, body.code))


@router.post(
    "/recovery-codes",
    response_model=MfaRecoveryCodesEnvelope,
    operation_id="regenerateMfaRecoveryCodes",
    summary="Generar una lista nueva de códigos de recuperación",
    description=(
        "CA4. Pide un código TOTP vigente (no uno de recuperación) y reemplaza "
        "la lista: los códigos anteriores dejan de servir, usados o no."
    ),
    responses={
        status.HTTP_400_BAD_REQUEST: problem_response_spec("El código no es válido"),
        status.HTTP_409_CONFLICT: problem_response_spec("El 2FA no está activo"),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "El código no tiene 6 dígitos"
        ),
    },
)
def regenerate_recovery_codes(
    body: MfaEnableRequest, service: MfaServiceDep, current_user: CurrentUserDep
) -> MfaRecoveryCodesEnvelope:
    return MfaRecoveryCodesEnvelope(
        data=service.regenerate_recovery_codes(current_user, body.code)
    )


@router.post(
    "/disable",
    status_code=status.HTTP_204_NO_CONTENT,
    operation_id="disableMfa",
    summary="Desactivar el 2FA",
    description=(
        "CA5. Pide la contraseña de la cuenta; borra el secreto y todos los "
        "códigos de recuperación."
    ),
    responses={
        status.HTTP_401_UNAUTHORIZED: problem_response_spec(
            "La contraseña es incorrecta"
        ),
        status.HTTP_409_CONFLICT: problem_response_spec("El 2FA no está activo"),
        status.HTTP_429_TOO_MANY_REQUESTS: problem_response_spec(
            "Demasiados intentos de contraseña (5 cada 15 minutos)"
        ),
    },
)
def disable_mfa(
    body: MfaDisableRequest, service: MfaServiceDep, current_user: CurrentUserDep
) -> Response:
    service.disable(current_user, body.password)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
