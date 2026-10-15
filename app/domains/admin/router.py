from typing import Annotated

from fastapi import APIRouter, Depends, Query
from fastapi import status as http_status

from app.core.database import SessionDep
from app.core.dependencies import require_staff
from app.core.error import problem_response_spec
from app.domains.admin.repositories import AdminUserRepository
from app.domains.admin.schemas import AdminUserListResponse, UserStatus
from app.domains.admin.services import AdminUserService

router = APIRouter(
    prefix="/admin/users",
    tags=["Admin"],
    dependencies=[Depends(require_staff)],
)


def get_admin_user_service(session: SessionDep) -> AdminUserService:
    repository = AdminUserRepository(session)
    return AdminUserService(repository)


AdminUserServiceDep = Annotated[AdminUserService, Depends(get_admin_user_service)]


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
