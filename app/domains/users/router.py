import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, UploadFile, status

from app.core.database import SessionDep
from app.core.dependencies import get_current_user
from app.core.error import problem_response_spec
from app.domains.users.repositories import UserRepository
from app.domains.users.schemas import (
    RegisterUserRequest,
    RegisterUserResponse,
    UserResponseWrapper,
    UserUpdateRequest,
)
from app.domains.users.services import UserService, user_to_user_response

router = APIRouter(prefix="/users", tags=["Users"])


def get_user_service(session: SessionDep) -> UserService:
    repository = UserRepository(session)
    return UserService(repository)


UserServiceDep = Annotated[UserService, Depends(get_user_service)]
CurrentUserDep = Annotated[uuid.UUID, Depends(get_current_user)]
AvatarFile = Annotated[UploadFile, File(...)]


@router.post(
    "",
    response_model=RegisterUserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Registrar un nuevo usuario",
    responses={
        status.HTTP_409_CONFLICT: problem_response_spec(
            "El correo electrónico ya está en uso"
        ),
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "Email con formato inválido o contraseña que no cumple los requisitos mínimos"
        ),
    },
)
def register_user(
    body: RegisterUserRequest,
    service: UserServiceDep,
) -> RegisterUserResponse:
    auth_result = service.register_user(body)
    return RegisterUserResponse(data=auth_result)


@router.get("/me", response_model=UserResponseWrapper, summary="Ver el perfil propio")
def get_logged_user_profile(
    service: UserServiceDep,
    current_user: CurrentUserDep,
) -> UserResponseWrapper:
    user = service.get_user_by_id(current_user)
    return UserResponseWrapper(data=user_to_user_response(user))


@router.patch(
    "/me",
    response_model=UserResponseWrapper,
    summary="Editar el perfil propio",
    responses={
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "Datos proporcionados no válidos"
        )
    },
)
def update_profile(
    body: UserUpdateRequest,
    service: UserServiceDep,
    current_user: CurrentUserDep,
) -> UserResponseWrapper:
    user = service.update_user(current_user, body)
    return UserResponseWrapper(data=user)


@router.put(
    "/me/avatar",
    response_model=UserResponseWrapper,
    summary="Subir o reemplazar foto de perfil",
    responses={
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "Formato o tamaño de archivo no soportado"
        )
    },
)
async def update_profile_avatar(
    service: UserServiceDep,
    file: AvatarFile,
    current_user: CurrentUserDep,
) -> UserResponseWrapper:
    user = await service.update_profile_avatar(current_user, file)
    return UserResponseWrapper(data=user)
