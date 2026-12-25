"""Database settings and connection helper shared by the test modules."""

import os
import subprocess
import sys
from pathlib import Path

import psycopg
import pytest
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

ROLES = (
    "migration_owner",
    "analyst_reader",
    "commander_reader",
    "ingestion_writer",
    "checkpoint_writer",
)
ROOT = Path(__file__).parents[1]
LOOPBACK_HOSTS = ("127.0.0.1", "localhost")
# libpq variables that can send the connection elsewhere, whatever the host says.
REDIRECTING_VARIABLES = ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE")
ALEMBIC = (sys.executable, "-m", "alembic")


class DatabaseSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=Path(__file__).parents[1] / ".env",
        extra="ignore",
        hide_input_in_errors=True,  # a missing variable must not print the others
    )

    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    postgres_db: str = "vulnorrery"
    migration_owner_password: SecretStr
    analyst_reader_password: SecretStr
    commander_reader_password: SecretStr
    ingestion_writer_password: SecretStr
    checkpoint_writer_password: SecretStr

    def password_for(self, role: str) -> SecretStr:
        return getattr(self, f"{role}_password")


def connect(
    settings: DatabaseSettings, role: str, password: SecretStr | None = None
) -> psycopg.Connection:
    """Connect as role without letting a failure traceback print the password.

    Pytest prints each frame's arguments: the password stays a SecretStr here, and
    psycopg's frames, which hold the conninfo, are dropped from the error.
    """
    secret = settings.password_for(role) if password is None else password
    try:
        return psycopg.connect(
            host=settings.postgres_host,
            port=settings.postgres_port,
            dbname=settings.postgres_db,
            user=role,
            password=secret.get_secret_value(),
            connect_timeout=5,
        )
    except psycopg.OperationalError as error:
        raise psycopg.OperationalError(str(error)) from None


def upgrade_to_head(settings: DatabaseSettings) -> None:
    """Run `alembic upgrade head`, but only against a database on this machine.

    Alembic runs in a subprocess: an in-process connection failure would make pytest
    print psycopg's conninfo, password included.
    """
    refusal = "refusing to migrate"
    if settings.postgres_host not in LOOPBACK_HOSTS:
        pytest.fail(f"{refusal}: POSTGRES_HOST={settings.postgres_host!r} is remote")
    for variable in REDIRECTING_VARIABLES:
        if os.environ.get(variable):
            pytest.fail(f"{refusal}: {variable} is set")
    result = subprocess.run(
        [*ALEMBIC, "upgrade", "head"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        pytest.fail(f"alembic upgrade head failed:\n{result.stdout}{result.stderr}")


@pytest.fixture(scope="session")
def migrated() -> DatabaseSettings:
    settings = DatabaseSettings()
    upgrade_to_head(settings)
    return settings
