import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, Query, UploadFile, status

from app.core.database import SessionDep
from app.core.dependencies import get_correlation_id, get_current_user
from app.core.error import ProblemException, problem_response_spec
from app.domains.users.repositories import UserRepository
from app.domains.users.schemas import (
    PublicUserResponseWrapper,
    PublicUsersResponseWrapper,
    RegisterUserRequest,
    RegisterUserResponse,
    UserResponseWrapper,
    UserUpdateRequest,
)
from app.domains.users.services import UserService, user_to_user_response
from app.integrations.events import EventPublisher, get_event_publisher

router = APIRouter(prefix="/users", tags=["Users"])


def get_user_service(
    session: SessionDep,
    publisher: Annotated[EventPublisher, Depends(get_event_publisher)],
) -> UserService:
    repository = UserRepository(session)
    return UserService(repository, publisher)


UserServiceDep = Annotated[UserService, Depends(get_user_service)]
CurrentUserDep = Annotated[uuid.UUID, Depends(get_current_user)]
CorrelationIdDep = Annotated[str | None, Depends(get_correlation_id)]
AvatarFile = Annotated[UploadFile, File(...)]

MAX_BATCH_IDS = 100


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
    correlation_id: CorrelationIdDep,
) -> UserResponseWrapper:
    user = service.update_user(current_user, body, correlation_id)
    return UserResponseWrapper(data=user)


@router.put(
    "/me/avatar",
    response_model=UserResponseWrapper,
    summary="Subir o reemplazar foto de perfil",
    responses={
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "Formato o tamaño de archivo no soportado"
        ),
        status.HTTP_503_SERVICE_UNAVAILABLE: problem_response_spec(
            "Servicio de almacenamiento (Cloudinary) no disponible"
        ),
        status.HTTP_504_GATEWAY_TIMEOUT: problem_response_spec(
            "Tiempo de espera agotado al subir el avatar"
        ),
    },
)
async def update_profile_avatar(
    service: UserServiceDep,
    file: AvatarFile,
    current_user: CurrentUserDep,
    correlation_id: CorrelationIdDep,
) -> UserResponseWrapper:
    user = await service.update_profile_avatar(current_user, file, correlation_id)
    return UserResponseWrapper(data=user)


@router.get(
    "",
    response_model=PublicUsersResponseWrapper,
    summary="Ver perfiles públicos por lote",
    description="`ids` es una lista de UUID separados por coma, hasta 100. "
    "Los inexistentes y los suspendidos no vienen en la respuesta.",
    responses={
        status.HTTP_422_UNPROCESSABLE_ENTITY: problem_response_spec(
            "`ids` vacío, con un UUID inválido o con más de 100 ids"
        )
    },
)
def get_public_profiles(
    service: UserServiceDep,
    _current_user: CurrentUserDep,
    ids: Annotated[str, Query(description="UUID separados por coma")],
) -> PublicUsersResponseWrapper:
    try:
        user_ids = [uuid.UUID(raw.strip()) for raw in ids.split(",") if raw.strip()]
    except ValueError:
        raise ProblemException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            title="Error de validación",
            detail="ids debe ser una lista de UUID separados por coma",
        )
    if not user_ids or len(user_ids) > MAX_BATCH_IDS:
        raise ProblemException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            title="Error de validación",
            detail=f"ids debe tener entre 1 y {MAX_BATCH_IDS} elementos",
        )
    return PublicUsersResponseWrapper(data=service.get_public_users(user_ids))


@router.get(
    "/{user_id}",
    response_model=PublicUserResponseWrapper,
    summary="Ver el perfil público de un usuario",
    responses={
        status.HTTP_404_NOT_FOUND: problem_response_spec(
            "El usuario no existe o su cuenta está suspendida"
        )
    },
)
def get_public_profile(
    user_id: uuid.UUID,
    service: UserServiceDep,
    _current_user: CurrentUserDep,
) -> PublicUserResponseWrapper:
    return PublicUserResponseWrapper(data=service.get_public_user(user_id))
