"""Runtime settings, read from the environment and the project's .env file."""

from collections.abc import Mapping
from pathlib import Path

from dotenv import dotenv_values
from pydantic import SecretStr
from pydantic_settings import (
    BaseSettings,
    DotEnvSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)
from pydantic_settings.sources.utils import parse_env_vars


class _LiteralDotEnvSource(DotEnvSettingsSource):
    # Private hook, checked against pydantic-settings 2.16.4. If an upgrade renames it,
    # interpolation comes back: tests/integration/test_env_file.py catches that.
    def _read_env_file(self, file_path: Path) -> Mapping[str, str | None]:
        values = dotenv_values(
            file_path,
            encoding=self.env_file_encoding or "utf-8",
            interpolate=False,
        )
        return parse_env_vars(
            values,
            self.case_sensitive,
            self.env_ignore_empty,
            self.env_parse_none_str,
        )


class LiteralEnvSettings(BaseSettings):
    """Base for every settings class: ${...} in .env is literal text.

    pydantic-settings always interpolates and has no option to stop it, while Docker
    Compose keeps a single-quoted value as it is. A password must reach the server
    and the application unchanged.
    """

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: DotEnvSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        literal = _LiteralDotEnvSource(
            settings_cls,
            # Carries per-instance overrides over, including _env_file=None.
            env_file=dotenv_settings.env_file,
            env_file_encoding=dotenv_settings.env_file_encoding,
            env_file_depth=dotenv_settings.env_file_depth,
            case_sensitive=dotenv_settings.case_sensitive,
            env_prefix=dotenv_settings.env_prefix,
            env_ignore_empty=dotenv_settings.env_ignore_empty,
            env_parse_none_str=dotenv_settings.env_parse_none_str,
        )
        return init_settings, env_settings, literal, file_secret_settings


class RuntimeDatabaseSettings(LiteralEnvSettings):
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
