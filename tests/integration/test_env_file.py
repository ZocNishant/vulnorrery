""".env values are read literally, as Docker Compose reads single quotes (M0.1).

Every value here is a dummy, and no test reads the real .env.
"""

import os
import secrets
import shutil
from pathlib import Path

import pytest
from alembic.script import ScriptDirectory
from conftest import (
    ALEMBIC,
    HOST_VARIABLES,
    PASSWORD_VARIABLES,
    ROOT,
    DatabaseSettings,
    Disposable,
    HiddenEnvironment,
    run_child,
)
from pydantic import ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from vulnorrery.core.config import RuntimeDatabaseSettings

LITERAL = "p${UNDEFINED}q $HOME # x"
SETTINGS_CLASSES = (RuntimeDatabaseSettings, DatabaseSettings)
VARIABLES = (*PASSWORD_VARIABLES, "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB")


@pytest.fixture(autouse=True)
def nothing_exported(monkeypatch: pytest.MonkeyPatch) -> None:
    """An exported variable would mask the file."""
    for name in (*VARIABLES, "UNDEFINED"):
        monkeypatch.delenv(name, raising=False)


def write_env(path: Path, value: str) -> Path:
    """A .env giving every password as the same single-quoted value."""
    path.write_text("".join(f"{name}='{value}'\n" for name in PASSWORD_VARIABLES))
    return path


def host_environment() -> HiddenEnvironment:
    """For a child process: no password of this process, which would win over .env."""
    return HiddenEnvironment(
        {name: os.environ[name] for name in HOST_VARIABLES if name in os.environ}
    )


def password_fields(settings_class: type[BaseSettings]) -> list[str]:
    return [name for name in settings_class.model_fields if name.endswith("_password")]


def passwords(settings: BaseSettings) -> set[str]:
    return {
        getattr(settings, name).get_secret_value()
        for name in password_fields(type(settings))
    }


def test_runtime_settings_load_only_the_runtime_passwords() -> None:
    assert password_fields(RuntimeDatabaseSettings) == [
        "analyst_reader_password",
        "commander_reader_password",
        "checkpoint_writer_password",
    ]


@pytest.mark.parametrize("undefined", [None, "expanded"])
@pytest.mark.parametrize("settings_class", SETTINGS_CLASSES)
def test_single_quoted_value_is_literal(
    settings_class: type[BaseSettings],
    undefined: str | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if undefined is not None:
        monkeypatch.setenv("UNDEFINED", undefined)
    env_file = write_env(tmp_path / ".env", LITERAL)

    assert passwords(settings_class(_env_file=env_file)) == {LITERAL}


@pytest.mark.parametrize("settings_class", SETTINGS_CLASSES)
def test_configured_env_file_is_read_literally_unless_disabled(
    settings_class: type[BaseSettings], tmp_path: Path
) -> None:
    env_file = write_env(tmp_path / ".env", LITERAL)

    class Configured(settings_class):
        model_config = SettingsConfigDict(env_file=env_file)

    assert passwords(Configured()) == {LITERAL}
    with pytest.raises(ValidationError):
        Configured(_env_file=None)


@pytest.mark.parametrize("settings_class", SETTINGS_CLASSES)
def test_exported_variable_wins_over_the_env_file(
    settings_class: type[BaseSettings],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_file = write_env(tmp_path / ".env", LITERAL)
    for name in PASSWORD_VARIABLES:
        monkeypatch.setenv(name, "zq-exported")

    assert passwords(settings_class(_env_file=env_file)) == {"zq-exported"}


@pytest.mark.parametrize("settings_class", SETTINGS_CLASSES)
def test_docker_compose_reads_the_same_value(
    settings_class: type[BaseSettings], tmp_path: Path
) -> None:
    env_file = write_env(tmp_path / ".env", LITERAL)
    compose_file = tmp_path / "compose.yml"
    compose_file.write_text("services:\n  unused:\n    image: scratch\n")
    result = run_child(
        [
            "docker",
            "compose",
            "--file",
            str(compose_file),
            "--project-name",
            f"vulnorrery-test-{secrets.token_hex(8)}",  # nothing is created
            "--env-file",
            str(env_file),
            "config",
            "--environment",  # one NAME=value per line, unescaped
        ],
        host_environment(),
        60,
    )
    assert result.returncode == 0, result.stderr
    lines = dict(
        line.split("=", 1) for line in result.stdout.splitlines() if "=" in line
    )
    from_compose = {lines.get(name.upper()) for name in password_fields(settings_class)}

    assert from_compose == passwords(settings_class(_env_file=env_file))
    assert from_compose == {LITERAL}


def test_alembic_reads_a_literal_password_from_its_env_file(
    disposable: Disposable, tmp_path: Path
) -> None:
    """migrations/env.py reads the .env beside it, so it runs from a copy."""
    settings = disposable.settings
    password = settings.migration_owner_password
    shutil.copy(ROOT / "alembic.ini", tmp_path)
    shutil.copytree(
        ROOT / "migrations",
        tmp_path / "migrations",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    (tmp_path / ".env").write_text(
        f"POSTGRES_HOST={settings.postgres_host}\n"
        f"POSTGRES_PORT={settings.postgres_port}\n"
        f"POSTGRES_DB={settings.postgres_db}\n"
        f"MIGRATION_OWNER_PASSWORD='{password.get_secret_value()}'\n"
    )
    result = run_child(
        [*ALEMBIC, "--config", str(tmp_path / "alembic.ini"), "current"],
        host_environment(),
        60,
    )

    returncode = result.returncode
    # Locals only: a failing assertion on result would print it unredacted.
    output = (result.stdout + result.stderr).replace(password.get_secret_value(), "***")
    head = ScriptDirectory(str(ROOT / "migrations")).get_current_head()
    assert returncode == 0, output
    assert f"{head} (head)" in output
