import logging
import sys

from app.core.config import get_settings


def setup_logging() -> None:
    log_format = "%(asctime)s [%(levelname)s] [%(name)s]: %(message)s"
    date_format = "%Y-%m-%d %H:%M:%S"

    level = getattr(logging, get_settings().LOG_LEVEL.upper(), logging.INFO)

    logging.basicConfig(
        level=level,
        format=log_format,
        datefmt=date_format,
        handlers=[logging.StreamHandler(sys.stdout)],
        force=True,
    )

    # Adjust log level for noisy loggers if necessary
    logging.getLogger("uvicorn.access").setLevel(level)


logger = logging.getLogger("identity")
