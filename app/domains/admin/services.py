from app.domains.admin.repositories import AdminUserRepository
from app.domains.admin.schemas import (
    AdminUserListResponse,
    AdminUserResponse,
    PaginationMeta,
    UserStatus,
)
from app.domains.users.models import User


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
