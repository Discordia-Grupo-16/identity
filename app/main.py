from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.core.error import setup_exception_handlers
from app.core.logging import logger, setup_logging
from app.domains.admin.router import router as admin_router
from app.domains.monitoring.router import router as monitoring_router
from app.domains.sessions.router import router as sessions_router
from app.domains.users.router import router as users_router
from app.integrations.cloudinary import init_cloudinary


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Application lifespan: logging setup and startup/shutdown lifecycle."""
    setup_logging()
    logger.info("Starting Discordia Identity Service")
    init_cloudinary()
    yield
    logger.info("Stopping Discordia Identity Service")


app = FastAPI(
    title="Discordia Identity Service",
    description="Identity, Authentication and Account Microservice for Discordia.",
    version="0.1.0",
    lifespan=lifespan,
)

# Global exception handlers setup (application/problem+json)
setup_exception_handlers(app)

# Router registration
app.include_router(monitoring_router)
app.include_router(users_router)
app.include_router(admin_router)
app.include_router(sessions_router)

if __name__ == "__main__":
    import uvicorn

    from app.core.config import get_settings

    current_settings = get_settings()
    logger.info(
        f"Starting server on {current_settings.HOST}:{current_settings.PORT} in {current_settings.ENVIRONMENT} mode"
    )
    uvicorn.run(
        "app.main:app",
        host=current_settings.HOST,
        port=current_settings.PORT,
        reload=(current_settings.ENVIRONMENT == "development"),
    )
