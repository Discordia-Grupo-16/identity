import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from fastapi import status as http_status

from app.core.config import get_settings
from app.core.database import SessionDep
from app.core.dependencies import get_correlation_id, get_current_user, require_staff
from app.core.error import problem_response_spec
from app.domains.admin.repositories import AdminUserRepository
from app.domains.admin.schemas import (
    AdminUserEnvelope,
    AdminUserListResponse,
    UserStatus,
)
from app.domains.admin.services import AdminUserService, UserSuspensionService
from app.integrations.events import EventPublisher, get_event_publisher
from app.integrations.redis import TokenRevocationStore, get_token_revocation_store

router = APIRouter(
    prefix="/admin/users",
    tags=["Admin"],
    dependencies=[Depends(require_staff)],
)


def get_admin_user_service(session: SessionDep) -> AdminUserService:
    repository = AdminUserRepository(session)
    return AdminUserService(repository)


AdminUserServiceDep = Annotated[AdminUserService, Depends(get_admin_user_service)]


def get_user_suspension_service(
    session: SessionDep,
    revocation_store: Annotated[
        TokenRevocationStore, Depends(get_token_revocation_store)
    ],
    publisher: Annotated[EventPublisher, Depends(get_event_publisher)],
) -> UserSuspensionService:
    return UserSuspensionService(
        AdminUserRepository(session),
        revocation_store,
        publisher,
        # Upper bound of an access token's remaining life (E6).
        access_token_ttl_seconds=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


UserSuspensionServiceDep = Annotated[
    UserSuspensionService, Depends(get_user_suspension_service)
]


@router.get(
    "",
    response_model=AdminUserListResponse,
    summary="Listar usuarios (backoffice)",
    responses={
        http_status.HTTP_403_FORBIDDEN: problem_response_spec(
            "El usuario autenticado no tiene rol de staff"
        ),
        http_status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "Parámetros de búsqueda o paginación inválidos"
        ),
    },
)
def list_users(
    service: AdminUserServiceDep,
    search: Annotated[str | None, Query(max_length=100)] = None,
    status: Annotated[UserStatus | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AdminUserListResponse:
    return service.list_users(search, status, limit, offset)


@router.post(
    "/{user_id}/suspension",
    response_model=AdminUserEnvelope,
    summary="Suspender una cuenta (backoffice)",
    responses={
        http_status.HTTP_403_FORBIDDEN: problem_response_spec(
            "El usuario autenticado no tiene rol de staff, o la cuenta a "
            "suspender es de staff"
        ),
        http_status.HTTP_404_NOT_FOUND: problem_response_spec(
            "No existe un usuario con ese id"
        ),
        http_status.HTTP_409_CONFLICT: problem_response_spec(
            "La cuenta ya está suspendida"
        ),
        http_status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "`user_id` no es un UUID"
        ),
    },
)
def suspend_user(
    user_id: uuid.UUID,
    staff_id: Annotated[uuid.UUID, Depends(get_current_user)],
    correlation_id: Annotated[str | None, Depends(get_correlation_id)],
    service: UserSuspensionServiceDep,
) -> AdminUserEnvelope:
    return service.suspend(user_id, staff_id, correlation_id)


@router.delete(
    "/{user_id}/suspension",
    response_model=AdminUserEnvelope,
    summary="Reactivar una cuenta suspendida (backoffice)",
    responses={
        http_status.HTTP_403_FORBIDDEN: problem_response_spec(
            "El usuario autenticado no tiene rol de staff"
        ),
        http_status.HTTP_404_NOT_FOUND: problem_response_spec(
            "No existe un usuario con ese id"
        ),
        http_status.HTTP_409_CONFLICT: problem_response_spec(
            "La cuenta no está suspendida"
        ),
        http_status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "`user_id` no es un UUID"
        ),
    },
)
def reactivate_user(
    user_id: uuid.UUID,
    staff_id: Annotated[uuid.UUID, Depends(get_current_user)],
    correlation_id: Annotated[str | None, Depends(get_correlation_id)],
    service: UserSuspensionServiceDep,
) -> AdminUserEnvelope:
    return service.reactivate(user_id, staff_id, correlation_id)
