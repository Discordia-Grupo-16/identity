from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.core.database import SessionDep
from app.core.error import ErrorResponse
from app.domains.users.repositories import UserRepository
from app.domains.users.schemas import RegisterUserRequest, RegisterUserResponse
from app.domains.users.services import UserService

router = APIRouter(prefix="/users", tags=["Users"])


def get_user_service(session: SessionDep) -> UserService:
    repository = UserRepository(session)
    return UserService(repository)


UserServiceDep = Annotated[UserService, Depends(get_user_service)]


@router.post(
    "",
    response_model=RegisterUserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Registrar un nuevo usuario",
    responses={
        status.HTTP_409_CONFLICT: {
            "model": ErrorResponse,
            "description": "El correo electrónico ya está en uso",
        },
        status.HTTP_422_UNPROCESSABLE_ENTITY: {
            "model": ErrorResponse,
            "description": "Email con formato inválido o contraseña que no cumple los requisitos mínimos",
        },
    },
)
def register_user(
    body: RegisterUserRequest,
    service: UserServiceDep,
) -> RegisterUserResponse:
    auth_result = service.register_user(body)
    return RegisterUserResponse(data=auth_result)
