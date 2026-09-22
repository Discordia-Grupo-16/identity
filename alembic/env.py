from logging.config import fileConfig

from sqlalchemy import pool
from sqlmodel import SQLModel, create_engine

from alembic import context
from app.core.config import get_settings

# 1. Import all models so they are registered in SQLModel.metadata.
#    Add a new import line for each domain that defines table models.
from app.domains.monitoring.models import *
from app.domains.sessions.models import *
from app.domains.users.models import *

# Alembic Config object
config = context.config

# Dynamically override sqlalchemy.url with get_settings().database_url
config.set_main_option("sqlalchemy.url", get_settings().database_url)

# Setup loggers
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# 2. Assign unified metadata from SQLModel
target_metadata = SQLModel.metadata


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = get_settings().database_url
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    connectable = create_engine(
        get_settings().database_url,
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
