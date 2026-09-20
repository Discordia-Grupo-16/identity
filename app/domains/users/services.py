from fastapi import status

from app.core.error import ProblemException
from app.core.security import (
    create_access_token,
    create_refresh_token,
    get_password_hash,
)
from app.domains.users.models import User
from app.domains.users.repositories import UserRepository
from app.domains.users.schemas import AuthResult, RegisterUserRequest, UserResponse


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
