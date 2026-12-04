from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from discordia_pubsub import connect, load_config
from fastapi import FastAPI

from app.core.config import get_settings
from app.core.error import setup_exception_handlers
from app.core.logging import logger, setup_logging
from app.domains.admin.router import router as admin_router
from app.domains.incidents.router import router as incidents_router
from app.domains.mfa.router import router as mfa_router
from app.domains.monitoring.router import router as monitoring_router
from app.domains.password_resets.router import router as password_resets_router
from app.domains.sessions.router import router as sessions_router
from app.domains.users.router import router as users_router
from app.integrations.cloudinary import init_cloudinary
from app.integrations.email import get_email_sender
from app.integrations.events import BusEventPublisher, DisabledEventPublisher


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Application lifespan: logging setup and startup/shutdown lifecycle."""
    setup_logging()
    logger.info("Starting Discordia Identity Service")
    init_cloudinary()
    get_email_sender()  # fails fast on a setup that could not send email
    settings = get_settings()
    bus_client = None
    if settings.EVENT_BUS_ENABLED:
        # A dict, not os.environ: pydantic-settings reads .env but does not export it.
        config = load_config(
            {"RABBITMQ_URL": settings.RABBITMQ_URL, "SERVICE_NAME": "identity"}
        )
        bus_client = await connect(config)
        app.state.event_publisher = BusEventPublisher(bus_client)
        logger.info("Event bus connected")
    else:
        app.state.event_publisher = DisabledEventPublisher()
        logger.warning("Event bus disabled (EVENT_BUS_ENABLED=false)")
    yield
    if bus_client is not None:
        await bus_client.close()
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
app.include_router(mfa_router)
app.include_router(admin_router)
app.include_router(incidents_router)
app.include_router(sessions_router)
app.include_router(password_resets_router)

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
