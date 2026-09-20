from fastapi import APIRouter, HTTPException, status
from sqlmodel import select

from app.core.database import SessionDep
from app.domains.monitoring.schemas import LivenessResponse, ReadinessResponse

router = APIRouter(tags=["monitoring"])


@router.get("/livez")
def livez() -> LivenessResponse:
    """Validate that the HTTP process is alive.

    Only performs local checks. Does not query database or
    external services.
    """
    return LivenessResponse(status="ok")


@router.get("/readyz")
def readyz(session: SessionDep) -> ReadinessResponse:
    """Validate that the service is ready to operate.

    Checks connectivity to the PostgreSQL database. If it does not respond,
    returns an HTTP 503 (Service Unavailable) status code.
    """
    try:
        session.exec(select(1))
    except Exception:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection is unavailable",
        ) from None
    return ReadinessResponse(status="ready", database="connected")
