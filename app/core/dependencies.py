import uuid
from typing import Annotated

from fastapi import Header, HTTPException, status

from app.core.error import ProblemException

STAFF_ROLE = "staff"


def get_current_user(x_user_id: str = Header(...)) -> uuid.UUID:
    """
    El API Gateway valida el JWT y propaga el user_id como header.
    Este servicio confía en ese header — la autenticación ocurre en el gateway.
    """
    try:
        return uuid.UUID(x_user_id)
    except ValueError:
        raise HTTPException(status_code=401, detail="Header X-User-Id inválido")


def get_correlation_id(
    x_correlation_id: Annotated[str | None, Header()] = None,
) -> str | None:
    """The gateway's request id, reused as the event correlationId when it is a valid UUID."""
    if not x_correlation_id:
        return None
    try:
        return str(uuid.UUID(x_correlation_id))
    except ValueError:
        return None


def require_staff(x_user_role: Annotated[str | None, Header()] = None) -> None:
    """Backoffice endpoints: the gateway forwards the JWT role in X-User-Role (contract D4)."""
    if x_user_role != STAFF_ROLE:
        raise ProblemException(
            status_code=status.HTTP_403_FORBIDDEN,
            title="Acceso denegado",
            detail="Esta acción requiere el rol de staff de la plataforma.",
        )
