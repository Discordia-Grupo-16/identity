import asyncio
import time
import uuid

import cloudinary.uploader
from fastapi import UploadFile, status

from app.core.error import ProblemException
from app.core.logging import logger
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
from app.integrations.events import USER_PROFILE_UPDATED, EventPublisher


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


def _is_valid_image_type(content) -> bool:
    """Verifica los 'magic numbers' reales del archivo."""
    # JPEG (suele empezar con FF D8 FF)
    if content.startswith(b"\xff\xd8\xff"):
        return True
    # PNG (empieza con 89 50 4E 47 0D 0A 1A 0A)
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    # WebP (empieza con RIFF, luego 4 bytes de tamaño, luego WEBP)
    if content.startswith(b"RIFF") and content[8:12] == b"WEBP":
        return True
    return False


def user_to_public_response(user: User) -> PublicUserResponse:
    return PublicUserResponse(
        id=user.id,
        name=user.name,
        avatarUrl=user.avatar_url,
        bio=user.bio,
    )


def is_suspended(user: User) -> bool:
    """Return True if the account is suspended (`suspended_at` is set).

    A suspended account has no public profile (SCRUM-26, CA 3): both
    GET /users/{id} and GET /users?ids= rely on this check. It also cannot
    log in or refresh its session (SCRUM-81).
    """
    return user.suspended_at is not None


class UserService:
    def __init__(self, repository: UserRepository, publisher: EventPublisher):
        self.repository = repository
        self.publisher = publisher

    def _publish_profile_updated(
        self, user_id: uuid.UUID, correlation_id: str | None
    ) -> None:
        # Only the id travels on the bus (D17): consumers read the profile over HTTP, so no
        # personal data goes through the broker. Called after the commit, best effort (E10).
        self.publisher.publish(
            USER_PROFILE_UPDATED, {"userId": str(user_id)}, correlation_id
        )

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
        self,
        user_id: uuid.UUID,
        update_data: UserUpdateRequest,
        correlation_id: str | None = None,
    ) -> UserResponse:
        user = self.get_user_by_id(user_id)
        user.name = update_data.name
        user.bio = update_data.bio

        updated_user = self.repository.update(user)
        self._publish_profile_updated(user_id, correlation_id)
        return user_to_user_response(updated_user)

    async def update_profile_avatar(
        self,
        user_id: uuid.UUID,
        file: UploadFile,
        correlation_id: str | None = None,
    ) -> UserResponse:
        user = self.get_user_by_id(user_id)

        max_size = 5 * 1024 * 1024  # 5MB
        content = await file.read(max_size + 1)
        if len(content) > max_size:
            raise ProblemException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                title="Archivo demasiado grande",
                detail="El archivo supera los 5MB permitidos.",
            )
        if not content:
            raise ProblemException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                title="Archivo vacío",
                detail="El archivo está vacío.",
            )
        if not _is_valid_image_type(content):
            raise ProblemException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                title="Formato de archivo no soportado",
                detail="Use JPEG, PNG o WebP.",
            )

        try:
            upload_result = await asyncio.wait_for(
                asyncio.to_thread(
                    cloudinary.uploader.upload,
                    content,
                    public_id=f"discordia/avatars/{str(user_id)}",
                    overwrite=True,
                    invalidate=True,
                    allowed_formats=["jpg", "jpeg", "png", "webp"],
                ),
                timeout=15.0,
            )

            base_url = upload_result.get("secure_url")
            image_url = f"{base_url}?t={int(time.time())}"
        except TimeoutError:
            logger.error(f"Timeout uploading avatar to Cloudinary for user {user_id}")
            raise ProblemException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                title="Tiempo de espera agotado",
                detail="La subida de la imagen tardó demasiado tiempo.",
            )

        except Exception:
            logger.exception(f"Unexpected error uploading avatar for user {user_id}")
            raise ProblemException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                title="Servicio no disponible",
                detail="Error al subir la imagen a la nube.",
            )

        user.avatar_url = image_url
        updated_user = self.repository.update(user)
        self._publish_profile_updated(user_id, correlation_id)

        return user_to_user_response(updated_user)
