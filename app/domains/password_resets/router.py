from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Response, status

from app.core.database import SessionDep
from app.core.error import problem_response_spec
from app.domains.password_resets.repositories import PasswordResetRepository
from app.domains.password_resets.schemas import (
    PasswordResetAcceptedEnvelope,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    PasswordResetTokenRequest,
)
from app.domains.password_resets.services import PasswordResetService
from app.domains.users.repositories import UserRepository
from app.integrations.email import EmailSender, get_email_sender
from app.integrations.redis import (
    AttemptLimiter,
    TokenRevocationStore,
    get_attempt_limiter,
    get_token_revocation_store,
)

router = APIRouter(prefix="/password-resets", tags=["Password resets"])


def get_password_reset_service(
    session: SessionDep,
    email_sender: Annotated[EmailSender, Depends(get_email_sender)],
    revocation_store: Annotated[
        TokenRevocationStore, Depends(get_token_revocation_store)
    ],
    attempt_limiter: Annotated[AttemptLimiter, Depends(get_attempt_limiter)],
) -> PasswordResetService:
    return PasswordResetService(
        PasswordResetRepository(session),
        UserRepository(session),
        email_sender,
        revocation_store,
        attempt_limiter,
    )


PasswordResetServiceDep = Annotated[
    PasswordResetService, Depends(get_password_reset_service)
]


@router.post(
    "",
    response_model=PasswordResetAcceptedEnvelope,
    status_code=status.HTTP_202_ACCEPTED,
    operation_id="requestPasswordReset",
    summary="Pedir el link para recuperar la contraseña",
    description=(
        "CA1 y CA4. Responde siempre 202 con el mismo cuerpo, exista o no la "
        "cuenta, para no revelar qué emails están registrados. El email se manda "
        "en segundo plano."
    ),
    responses={
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "El email no tiene formato válido"
        )
    },
)
def request_password_reset(
    body: PasswordResetRequest,
    background_tasks: BackgroundTasks,
    service: PasswordResetServiceDep,
) -> PasswordResetAcceptedEnvelope:
    return PasswordResetAcceptedEnvelope(
        data=service.request_reset(str(body.email), background_tasks)
    )


@router.post(
    "/check",
    status_code=status.HTTP_204_NO_CONTENT,
    operation_id="checkPasswordReset",
    summary="Verificar que un token de recupero sirve",
    description=(
        "CA2. Lo usa la pantalla del link para avisar antes de que el usuario "
        "escriba la contraseña nueva. No consume el token."
    ),
    responses={
        status.HTTP_400_BAD_REQUEST: problem_response_spec(
            "El enlace no es válido o ya venció (inexistente, vencido o usado)"
        ),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec("Falta el token"),
    },
)
def check_password_reset(
    body: PasswordResetTokenRequest, service: PasswordResetServiceDep
) -> Response:
    service.check(body.token)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/confirm",
    status_code=status.HTTP_204_NO_CONTENT,
    operation_id="confirmPasswordReset",
    summary="Cambiar la contraseña con un token de recupero",
    description=(
        "CA3. En una sola transacción guarda la contraseña nueva, marca el token "
        "como usado y revoca todas las sesiones de la cuenta, cuyos access tokens "
        "van al denylist de Redis. No saltea el 2FA."
    ),
    responses={
        status.HTTP_400_BAD_REQUEST: problem_response_spec(
            "El enlace no es válido o ya venció"
        ),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "La contraseña nueva no cumple los requisitos (el token no se consume)"
        ),
    },
)
def confirm_password_reset(
    body: PasswordResetConfirmRequest, service: PasswordResetServiceDep
) -> Response:
    service.confirm(body.token, body.newPassword)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
