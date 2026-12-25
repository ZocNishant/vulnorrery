"""Database settings and connection helper shared by the test modules."""

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

import psycopg
import pytest
from alembic.script import ScriptDirectory
from pydantic import SecretStr
from pydantic_settings import SettingsConfigDict

from vulnorrery.core.config import LiteralEnvSettings, RuntimeDatabaseSettings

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

# The only parts of os.environ that a Docker child process receives.
HOST_VARIABLES = (
    "PATH",
    "HOME",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
)
PASSWORD_VARIABLES = (
    "POSTGRES_PASSWORD",
    *(f"{role}_password".upper() for role in ROLES),
)
PROJECT_PATTERN = re.compile(r"vulnorrery-test-[0-9a-f]{16}")
PROJECT_LABEL = "com.docker.compose.project"

TIERS = ("public", "tier1_analyst", "tier3_commander")
STATUSES = ("open", "remediated")
SEED_NAMESPACE = uuid.UUID("9b6f3c1e-7d0a-4c55-9a43-2f1f0e8d4b21")
SEEDED_FINDINGS = {
    (tier, status): uuid.uuid5(SEED_NAMESPACE, f"finding/{tier}/{status}")
    for tier in TIERS
    for status in STATUSES
}
SEEDED_CHUNKS = {tier: uuid.uuid5(SEED_NAMESPACE, f"chunk/{tier}") for tier in TIERS}
# (id, asset_id, cve_id, status, clearance_level)
SEEDED_FINDING_ROWS = tuple(
    (row_id, f"asset-{tier}-{status}", "CVE-2026-0001", status, tier)
    for (tier, status), row_id in SEEDED_FINDINGS.items()
)
# (id, document_id, chunk_index, content, clearance_level)
SEEDED_CHUNK_ROWS = tuple(
    (row_id, f"document-{tier}", 0, f"content for {tier}", tier)
    for tier, row_id in SEEDED_CHUNKS.items()
)


class DatabaseSettings(LiteralEnvSettings):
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


class HiddenEnvironment(dict):
    """A child process environment. Its repr, which pytest prints, shows nothing."""

    def __repr__(self) -> str:
        return "<environment hidden>"


def run_child(
    argv: list[str], environment: HiddenEnvironment | None, timeout: int
) -> subprocess.CompletedProcess[str]:
    """Run argv from ROOT. environment=None inherits this process's environment."""
    try:
        return subprocess.run(
            argv,
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        problem = f"timed out after {timeout}s"
    except OSError as error:
        problem = f"could not run ({type(error).__name__})"
    # Outside the except blocks: their traceback frames hold the environment.
    pytest.fail(f"{' '.join(argv)}: {problem}", pytrace=False)


def upgrade_to_head(
    settings: DatabaseSettings, environment: dict[str, str] | None = None
) -> None:
    """Run `alembic upgrade head`, but only against a database on this machine.

    Alembic runs in a subprocess: an in-process connection failure would make pytest
    print psycopg's conninfo, password included.

    Without an environment, Alembic reads the target from this process's environment
    and .env. With one, the child gets it, and settings chooses the target.
    """
    if environment is not None:
        # Rebound first, so that a traceback of this frame cannot print it.
        environment = HiddenEnvironment(environment)
        environment.update(
            POSTGRES_HOST=settings.postgres_host,
            POSTGRES_PORT=str(settings.postgres_port),
            POSTGRES_DB=settings.postgres_db,
            MIGRATION_OWNER_PASSWORD=settings.migration_owner_password.get_secret_value(),
        )
    refusal = "refusing to migrate"
    if settings.postgres_host not in LOOPBACK_HOSTS:
        pytest.fail(f"{refusal}: POSTGRES_HOST={settings.postgres_host!r} is remote")
    for variable in REDIRECTING_VARIABLES:
        if os.environ.get(variable):
            pytest.fail(f"{refusal}: {variable} is set")
    result = run_child([*ALEMBIC, "upgrade", "head"], environment, 60)
    if result.returncode != 0:
        pytest.fail(f"alembic upgrade head failed:\n{result.stdout}{result.stderr}")


@pytest.fixture(scope="session")
def migrated() -> DatabaseSettings:
    settings = DatabaseSettings()
    upgrade_to_head(settings)
    return settings


# The disposable database of the acceptance suite


class Disposable(NamedTuple):
    project: str
    settings: DatabaseSettings
    runtime: RuntimeDatabaseSettings


def free_loopback_port() -> int:
    while True:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        if port != 5432:  # the developer's database
            return port


def run_docker(
    argv: list[str], environment: HiddenEnvironment, timeout: int = 60
) -> str:
    """The command's stdout. Any failure fails the test run."""
    result = run_child(argv, environment, timeout)
    if result.returncode != 0:
        error = result.stderr
        for name in PASSWORD_VARIABLES:
            error = error.replace(environment[name], "***")
        pytest.fail(f"{' '.join(argv)} failed:\n{error}", pytrace=False)
    return result.stdout


def resolved_volume_name(
    compose: list[str], environment: HiddenEnvironment
) -> str | None:
    """Only the name leaves here: the resolved config contains the passwords."""
    config = run_docker([*compose, "config", "--format", "json"], environment)
    try:
        return json.loads(config)["volumes"]["pgdata"]["name"]
    except (ValueError, KeyError, TypeError):
        return None


def remove_project(
    project: str, compose: list[str], environment: HiddenEnvironment
) -> None:
    """`down -v` one generated project, then confirm that nothing of it is left."""
    if not PROJECT_PATTERN.fullmatch(project):
        pytest.fail(f"refusing to remove project {project!r}", pytrace=False)
    label = f"label={PROJECT_LABEL}={project}"
    listings = {
        "containers": ["docker", "ps", "--all", "--quiet", "--filter", label],
        "volumes": ["docker", "volume", "ls", "--quiet", "--filter", label],
        "networks": ["docker", "network", "ls", "--quiet", "--filter", label],
    }
    problems = []
    try:
        run_docker([*compose, "down", "--volumes", "--timeout", "10"], environment, 120)
    except pytest.fail.Exception as error:
        problems.append(str(error))
    for kind, listing in listings.items():
        try:
            left = run_docker(listing, environment).split()
        except pytest.fail.Exception as error:
            problems.append(str(error))
        else:
            if left:
                problems.append(f"{kind} left: {' '.join(left)}")
    if problems:
        # `compose down` needs every password set, so these commands avoid it.
        pytest.fail(
            "\n".join(
                [
                    f"cleanup of Compose project {project} failed:",
                    *problems,
                    "Remove it by hand:",
                    f"  docker rm --force --volumes {project}-postgres-1",
                    f"  docker volume rm {project}_pgdata",
                    f"  docker network rm {project}_default",
                ]
            ),
            pytrace=False,
        )


def current_revision(settings: DatabaseSettings) -> str | None:
    with connect(settings, "migration_owner") as connection:
        table = connection.execute("SELECT to_regclass('alembic_version')").fetchone()
        if table[0] is None:
            return None
        row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
    return None if row is None else row[0]


@pytest.fixture(scope="session")
def disposable(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Disposable]:
    """A migrated Postgres in its own Compose project, removed after the session.

    No value from the real .env is used: every one is generated or set here. The project
    is removed after a pass, a failure or Ctrl-C (SIGINT). SIGKILL or SIGTERM ends
    pytest without cleanup and can leave an orphan named vulnorrery-test-*. Other
    such projects are never touched, because one may belong to a concurrent run.
    """
    project = f"vulnorrery-test-{secrets.token_hex(8)}"
    env_file = tmp_path_factory.mktemp("compose") / "empty.env"
    env_file.touch()
    environment = HiddenEnvironment(
        {name: os.environ[name] for name in HOST_VARIABLES if name in os.environ}
    )
    # The literal ${UNDEFINED} fails the run if anything on the way expands it.
    environment.update(
        {
            name: secrets.token_urlsafe(24) + "${UNDEFINED}"
            for name in PASSWORD_VARIABLES
        }
    )
    environment.update(
        POSTGRES_HOST="127.0.0.1",
        POSTGRES_PORT=str(free_loopback_port()),
        POSTGRES_DB="vulnorrery",
    )
    compose = [
        "docker",
        "compose",
        "--file",
        str(ROOT / "docker-compose.yml"),
        "--project-name",
        project,
        "--env-file",
        str(env_file),
    ]
    # Fails here, with nothing to clean up, if there is no Docker daemon.
    run_docker(["docker", "version", "--format", "{{.Server.Version}}"], environment)
    volume = resolved_volume_name(compose, environment)
    if volume != f"{project}_pgdata":
        pytest.fail(f"refusing to start: the volume is {volume!r}", pytrace=False)
    try:
        # The long limit allows for a first image pull.
        run_docker(
            [*compose, "up", "--detach", "--wait", "--wait-timeout", "120"],
            environment,
            600,
        )
        fields = {name.lower(): environment[name] for name in PASSWORD_VARIABLES}
        del fields["postgres_password"]
        fields = {name: SecretStr(value) for name, value in fields.items()}
        target = {
            "postgres_host": environment["POSTGRES_HOST"],
            "postgres_port": int(environment["POSTGRES_PORT"]),
            "postgres_db": environment["POSTGRES_DB"],
        }
        settings = DatabaseSettings(_env_file=None, **target, **fields)
        runtime = RuntimeDatabaseSettings(
            _env_file=None,
            **target,
            analyst_reader_password=fields["analyst_reader_password"],
            commander_reader_password=fields["commander_reader_password"],
            checkpoint_writer_password=fields["checkpoint_writer_password"],
        )
        if current_revision(settings) is not None:
            pytest.fail("the disposable database was already migrated", pytrace=False)
        # Only what Alembic needs: upgrade_to_head adds the owner's password alone.
        host = {
            name: environment[name] for name in HOST_VARIABLES if name in environment
        }
        upgrade_to_head(settings, host)
        head = ScriptDirectory(str(ROOT / "migrations")).get_current_head()
        if current_revision(settings) != head:
            pytest.fail("the disposable database is not at head", pytrace=False)
        yield Disposable(project, settings, runtime)
    finally:
        remove_project(project, compose, environment)


@pytest.fixture(scope="session")
def seeded(disposable: Disposable) -> Disposable:
    """All three tiers in both tables; open and remediated findings in each tier."""
    with (
        connect(disposable.settings, "ingestion_writer") as connection,
        connection.cursor() as cursor,
    ):
        cursor.executemany(
            "INSERT INTO asset_vulnerabilities"
            " (id, asset_id, cve_id, status, clearance_level)"
            " VALUES (%s, %s, %s, %s, %s)",
            SEEDED_FINDING_ROWS,
        )
        cursor.executemany(
            "INSERT INTO document_chunks"
            " (id, document_id, chunk_index, content, clearance_level)"
            " VALUES (%s, %s, %s, %s, %s)",
            SEEDED_CHUNK_ROWS,
        )
    return disposable
