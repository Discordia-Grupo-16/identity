import uuid
from datetime import datetime, timezone

from fastapi import status

from app.core.dependencies import STAFF_ROLE
from app.core.error import ProblemException
from app.domains.admin.repositories import AdminUserRepository
from app.domains.admin.schemas import (
    AdminUserEnvelope,
    AdminUserListResponse,
    AdminUserResponse,
    PaginationMeta,
    UserStatus,
)
from app.domains.users.models import User
from app.integrations.events import USER_REACTIVATED, USER_SUSPENDED, EventPublisher
from app.integrations.redis import TokenRevocationStore


def user_status(user: User) -> UserStatus:
    return "suspended" if user.suspended_at is not None else "active"


def user_to_admin_response(user: User) -> AdminUserResponse:
    return AdminUserResponse(
        id=user.id,
        email=user.email,
        name=user.name,
        role=user.role,
        status=user_status(user),
        createdAt=user.created_at,
    )


class AdminUserService:
    def __init__(self, repository: AdminUserRepository):
        self.repository = repository

    def list_users(
        self,
        search: str | None,
        status: UserStatus | None,
        limit: int,
        offset: int,
    ) -> AdminUserListResponse:
        term = search.strip() if search else None
        users, total = self.repository.list_users(
            search=term or None, status=status, limit=limit, offset=offset
        )
        return AdminUserListResponse(
            data=[user_to_admin_response(u) for u in users],
            meta=PaginationMeta(total=total, limit=limit, offset=offset),
        )


class UserSuspensionService:
    def __init__(
        self,
        repository: AdminUserRepository,
        revocation_store: TokenRevocationStore,
        publisher: EventPublisher,
        access_token_ttl_seconds: int,
    ):
        self.repository = repository
        self.revocation_store = revocation_store
        self.publisher = publisher
        self.access_token_ttl_seconds = access_token_ttl_seconds

    def suspend(
        self,
        user_id: uuid.UUID,
        staff_id: uuid.UUID,
        correlation_id: str | None,
    ) -> AdminUserEnvelope:
        # Order matters (E3, E5): 404 -> staff target 403 -> conditional UPDATE and
        # session revocation (one transaction) -> Redis denylist -> publish.
        user = self.repository.get_by_id(user_id)
        if user is None:
            raise ProblemException(
                status_code=status.HTTP_404_NOT_FOUND,
                title="Usuario no encontrado",
                detail=f"No existe un usuario con id {user_id}",
            )
        if user.role == STAFF_ROLE:
            raise ProblemException(
                status_code=status.HTTP_403_FORBIDDEN,
                title="Acción no permitida",
                detail="No se puede suspender a un miembro del staff.",
            )

        jtis = self.repository.suspend(user_id, datetime.now(timezone.utc))
        if jtis is None:
            raise ProblemException(
                status_code=status.HTTP_409_CONFLICT,
                title="Cuenta ya suspendida",
                detail="La cuenta ya está suspendida.",
            )

        for jti in jtis:
            self.revocation_store.revoke_token(
                jti=jti, ttl_seconds=self.access_token_ttl_seconds
            )
        self.publisher.publish(
            USER_SUSPENDED,
            {"userId": str(user_id), "suspendedBy": str(staff_id)},
            correlation_id,
        )

        refreshed = self.repository.get_by_id(user_id)
        assert refreshed is not None
        return AdminUserEnvelope(data=user_to_admin_response(refreshed))

    def reactivate(
        self,
        user_id: uuid.UUID,
        staff_id: uuid.UUID,
        correlation_id: str | None,
    ) -> AdminUserEnvelope:
        # Order matters (E3): 404 -> conditional UPDATE (409) -> publish. Sessions and the
        # denylist are not touched: the user logs in again. A staff account is never
        # suspended, so it gets the 409 without an extra rule.
        if self.repository.get_by_id(user_id) is None:
            raise ProblemException(
                status_code=status.HTTP_404_NOT_FOUND,
                title="Usuario no encontrado",
                detail=f"No existe un usuario con id {user_id}",
            )
        if not self.repository.reactivate(user_id):
            raise ProblemException(
                status_code=status.HTTP_409_CONFLICT,
                title="Cuenta no suspendida",
                detail="La cuenta no está suspendida.",
            )

        self.publisher.publish(
            USER_REACTIVATED,
            {"userId": str(user_id), "reactivatedBy": str(staff_id)},
            correlation_id,
        )

        refreshed = self.repository.get_by_id(user_id)
        assert refreshed is not None
        return AdminUserEnvelope(data=user_to_admin_response(refreshed))
