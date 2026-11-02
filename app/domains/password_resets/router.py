from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, status

from app.core.database import SessionDep
from app.core.error import problem_response_spec
from app.domains.password_resets.repositories import PasswordResetRepository
from app.domains.password_resets.schemas import (
    PasswordResetAcceptedEnvelope,
    PasswordResetRequest,
)
from app.domains.password_resets.services import PasswordResetService
from app.domains.users.repositories import UserRepository
from app.integrations.email import EmailSender, get_email_sender

router = APIRouter(prefix="/password-resets", tags=["Password resets"])


def get_password_reset_service(
    session: SessionDep,
    email_sender: Annotated[EmailSender, Depends(get_email_sender)],
) -> PasswordResetService:
    return PasswordResetService(
        PasswordResetRepository(session), UserRepository(session), email_sender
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
