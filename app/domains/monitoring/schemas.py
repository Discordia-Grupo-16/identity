from sqlmodel import SQLModel


class LivenessResponse(SQLModel):
    """Response for the liveness verification endpoint (/livez)."""

    status: str = "ok"


class ReadinessResponse(SQLModel):
    """Response for the readiness verification endpoint (/readyz)."""

    status: str = "ready"
    database: str = "connected"
