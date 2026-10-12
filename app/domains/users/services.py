import uuid

from fastapi import UploadFile, status

from app.core.error import ProblemException
from app.core.security import (
    create_access_token,
    create_refresh_token,
    get_password_hash,
)
from app.domains.users.models import User
from app.domains.users.repositories import UserRepository
from app.domains.users.schemas import (
    AuthResult,
    PublicUserResponse,
    RegisterUserRequest,
    UserResponse,
    UserUpdateRequest,
)


def user_to_user_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        name=user.name,
        avatarUrl=user.avatar_url,
        bio=user.bio,
        role=user.role,
        createdAt=user.created_at,
    )


def user_to_public_response(user: User) -> PublicUserResponse:
    return PublicUserResponse(
        id=user.id,
        name=user.name,
        avatarUrl=user.avatar_url,
        bio=user.bio,
    )


def is_suspended(user: User) -> bool:
    """Una cuenta suspendida no tiene perfil público (CA 3 de SCRUM-26).

    TODO(SCRUM-81) — PENDIENTE PARA QUIEN IMPLEMENTE LA SUSPENSIÓN.
    El campo todavía no existe en `User`, así que hoy esto devuelve siempre
    False y ninguna cuenta se ve como suspendida. Al agregar la suspensión:
      1. Agregar la columna a `User` (acá se asume `suspended_at`, un
         `datetime | None`; si se llama distinto, cambiarlo en esta función)
         y su migración de Alembic.
      2. Reemplazar el `getattr` de abajo por el acceso directo al campo.
      3. En los tests, reemplazar el parche de `is_suspended` por un usuario
         realmente suspendido: tests/domains/users/test_router.py
         (test_public_profile_suspended_looks_like_unknown_ca3 y
         test_public_profiles_batch_skips_unknown_and_suspended) y
         tests/domains/users/test_services.py.
      4. Comprobar que GET /users/{id} da 404 y que GET /users?ids= omite la
         cuenta (los dos endpoints ya filtran con esta función).
    El nombre del campo no figura todavía en ningún contrato. Si algo de esto
    no cierra, hablarlo con Felipe (autor de SCRUM-26) antes de tocar el perfil
    público: él se encarga de esa parte.
    """
    return getattr(user, "suspended_at", None) is not None


class UserService:
    def __init__(self, repository: UserRepository):
        self.repository = repository

    def register_user(self, request: RegisterUserRequest) -> AuthResult:
        normalized_email = str(request.email).lower().strip()
        existing_user = self.repository.get_by_email(normalized_email)
        if existing_user is not None:
            raise ProblemException(
                status_code=status.HTTP_409_CONFLICT,
                title="Conflicto de registro",
                detail="El correo electrónico ya está en uso",
            )

        hashed_password = get_password_hash(request.password)
        new_user = User(
            email=normalized_email,
            name=request.name,
            hashed_password=hashed_password,
            role="user",
        )
        created_user = self.repository.create(new_user)

        access_token, expires_in = create_access_token(
            user_id=created_user.id,
            role=created_user.role,
        )
        refresh_token = create_refresh_token(user_id=created_user.id)

        user_response = UserResponse(
            id=created_user.id,
            email=created_user.email,
            name=created_user.name,
            role=created_user.role,
            avatarUrl=created_user.avatar_url,
            bio=created_user.bio,
            createdAt=created_user.created_at,
        )

        return AuthResult(
            user=user_response,
            accessToken=access_token,
            refreshToken=refresh_token,
            expiresIn=expires_in,
        )

    def get_user_by_id(self, user_id: uuid.UUID) -> User:
        user = self.repository.get_by_id(user_id)
        if user is None:
            raise ProblemException(
                status_code=status.HTTP_404_NOT_FOUND,
                title="Usuario no encontrado",
                detail="El usuario solicitado no existe",
            )
        return user

    def get_public_user(self, user_id: uuid.UUID) -> PublicUserResponse:
        user = self.repository.get_by_id(user_id)
        # Inexistente y suspendida dan la misma respuesta, para no revelar
        # si la cuenta existe (CA 3).
        if user is None or is_suspended(user):
            raise ProblemException(
                status_code=status.HTTP_404_NOT_FOUND,
                title="Perfil no disponible",
                detail="El perfil no está disponible",
            )
        return user_to_public_response(user)

    def get_public_users(self, user_ids: list[uuid.UUID]) -> list[PublicUserResponse]:
        """Perfiles por lote. Los inexistentes y suspendidos simplemente no vienen."""
        users = self.repository.get_by_ids(list(dict.fromkeys(user_ids)))
        return [user_to_public_response(u) for u in users if not is_suspended(u)]

    def update_user(
        self, user_id: uuid.UUID, update_data: UserUpdateRequest
    ) -> UserResponse:
        user = self.get_user_by_id(user_id)
        user.name = update_data.name
        user.bio = update_data.bio

        return user_to_user_response(self.repository.update(user))

    async def update_profile_avatar(
        self, user_id: uuid.UUID, file: UploadFile
    ) -> UserResponse:
        user = self.get_user_by_id(user_id)

        allowed_types = {"image/jpeg", "image/png", "image/webp"}
        if file.content_type not in allowed_types:
            raise ProblemException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                title="Formato de archivo no soportado",
                detail="Use JPEG, PNG o WebP.",
            )

        content = await file.read()
        if len(content) > 5 * 1024 * 1024:
            raise ProblemException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                title="Archivo demasiado grande",
                detail="El archivo supera los 5MB permitidos.",
            )

        # TODO a definir servicio de almacenamiento de imagenes
        # avatar_url = await self.storage_client.upload(content, file.filename)

        # user.avatar_url = avatar_url
        updated_user = self.repository.update(user)

        return user_to_user_response(updated_user)
