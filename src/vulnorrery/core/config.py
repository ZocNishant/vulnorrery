"""Runtime settings, read from the environment and the project's .env file."""

from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class RuntimeDatabaseSettings(BaseSettings):
    """The three runtime logins only: no owner, ingestion or superuser password."""

    model_config = SettingsConfigDict(
        env_file=Path(__file__).parents[3] / ".env",
        extra="ignore",  # the other passwords are not loaded
        hide_input_in_errors=True,
    )

    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    postgres_db: str = "vulnorrery"
    analyst_reader_password: SecretStr
    commander_reader_password: SecretStr
    checkpoint_writer_password: SecretStr
