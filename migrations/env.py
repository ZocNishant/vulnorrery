"""Run migrations online, as migration_owner and nobody else."""

from logging.config import fileConfig
from pathlib import Path

from alembic import context
from alembic.util import CommandError
from pydantic import SecretStr
from pydantic_settings import SettingsConfigDict
from sqlalchemy import create_engine, pool
from sqlalchemy.engine import URL

from vulnorrery.core.config import LiteralEnvSettings


class MigrationSettings(LiteralEnvSettings):
    model_config = SettingsConfigDict(
        env_file=Path(__file__).parents[1] / ".env",
        extra="ignore",  # the other passwords are not loaded
        hide_input_in_errors=True,
    )

    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    postgres_db: str = "vulnorrery"
    migration_owner_password: SecretStr


def run_migrations() -> None:
    settings = MigrationSettings()
    # Built here and passed straight to the engine: never in alembic.ini.
    url = URL.create(
        "postgresql+psycopg",
        username="migration_owner",
        password=settings.migration_owner_password.get_secret_value(),
        host=settings.postgres_host,
        port=settings.postgres_port,
        database=settings.postgres_db,
    )
    engine = create_engine(
        url, poolclass=pool.NullPool, connect_args={"connect_timeout": 5}
    )
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=None)
        with context.begin_transaction():
            context.run_migrations()


if context.config.config_file_name is not None:
    fileConfig(context.config.config_file_name)

if context.is_offline_mode():
    raise CommandError(
        "Offline mode is not supported: run alembic against a live database."
    )
run_migrations()
