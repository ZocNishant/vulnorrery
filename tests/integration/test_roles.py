"""Role bootstrap checks (M0.1 ST1) against the real Compose database.

These tests never skip: missing configuration or an unreachable database is a failure.
"""

import os
import socket
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from psycopg import errors, sql
from pydantic import SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

ROLES = (
    "migration_owner",
    "analyst_reader",
    "commander_reader",
    "ingestion_writer",
    "checkpoint_writer",
)
# (reader, role it must not be able to assume)
FORBIDDEN_SET_ROLE = (
    ("analyst_reader", "migration_owner"),
    ("analyst_reader", "commander_reader"),
    ("commander_reader", "migration_owner"),
)
# Large-object functions that must exist; the catalog test covers the whole family.
LARGE_OBJECT_FUNCTIONS = {
    "lo_close",
    "lo_create",
    "lo_creat",
    "lo_from_bytea",
    "lo_get",
    "lo_lseek",
    "lo_lseek64",
    "lo_open",
    "lo_put",
    "loread",
    "lo_tell",
    "lo_tell64",
    "lo_truncate",
    "lo_truncate64",
    "lo_unlink",
    "lowrite",
}
LARGE_OBJECT_WRITES = (
    ("lo_create", "SELECT lo_create(0)"),
    ("lo_from_bytea", r"SELECT lo_from_bytea(0, '\x00'::bytea)"),
    ("lo_open", "SELECT lo_open(1, 131072)"),  # INV_WRITE
    ("lo_put", r"SELECT lo_put(1, 0, '\x00'::bytea)"),
    ("lo_unlink", "SELECT lo_unlink(1)"),
)
SESSION_ID = "00000000-0000-0000-0000-000000000001"
SET_SESSION_ID = f"SELECT set_config('app.session_id', '{SESSION_ID}', false)"
# Each entry is the statements of one transaction; only the last must be refused.
STORE_SESSION_ID_ATTEMPTS = {
    "plain": (f"ALTER ROLE checkpoint_writer SET app.session_id = '{SESSION_ID}'",),
    "after-set_config": (
        SET_SESSION_ID,
        f"ALTER ROLE checkpoint_writer SET app.session_id = '{SESSION_ID}'",
    ),
    "from-current": (
        SET_SESSION_ID,
        "ALTER ROLE checkpoint_writer SET app.session_id FROM CURRENT",
    ),
    "in-database": (
        (
            "ALTER ROLE checkpoint_writer IN DATABASE {database}"
            f" SET app.session_id = '{SESSION_ID}'"
        ),
    ),
}


class DatabaseSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=Path(__file__).parents[2] / ".env",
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


@pytest.fixture(scope="module")
def settings() -> DatabaseSettings:
    return DatabaseSettings()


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


@pytest.fixture
def conn(settings: DatabaseSettings) -> Iterator[psycopg.Connection]:
    """Connection for catalog queries; any unprivileged role can read them."""
    with connect(settings, "analyst_reader") as connection:
        yield connection


@pytest.mark.parametrize("role", ROLES)
def test_role_logs_in_over_tcp_with_own_password(
    settings: DatabaseSettings, role: str
) -> None:
    with connect(settings, role) as connection:
        row = connection.execute(
            "SELECT current_user, inet_server_addr() IS NOT NULL"
        ).fetchone()
    assert row == (role, True)


@pytest.mark.parametrize("role", ROLES)
def test_wrong_password_is_rejected(settings: DatabaseSettings, role: str) -> None:
    wrong = SecretStr(settings.password_for(role).get_secret_value() + "-wrong")
    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        connect(settings, role, wrong).close()


def test_password_of_another_role_is_rejected(settings: DatabaseSettings) -> None:
    other = settings.password_for("commander_reader")
    with pytest.raises(
        psycopg.OperationalError, match="password authentication failed"
    ):
        connect(settings, "analyst_reader", other).close()


def test_server_major_version_is_16(conn: psycopg.Connection) -> None:
    assert conn.info.server_version // 10000 == 16


@pytest.mark.parametrize("database", ["postgres", "template1"])
@pytest.mark.parametrize("role", ROLES)
def test_role_cannot_use_maintenance_databases(
    conn: psycopg.Connection, role: str, database: str
) -> None:
    row = conn.execute(
        "SELECT has_database_privilege(%(role)s, %(db)s, 'CONNECT'),"
        " has_database_privilege(%(role)s, %(db)s, 'TEMPORARY')",
        {"role": role, "db": database},
    ).fetchone()
    assert row == (False, False)


def test_role_attributes_are_least_privilege(conn: psycopg.Connection) -> None:
    rows = conn.execute(
        "SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole,"
        " rolreplication, rolbypassrls FROM pg_roles WHERE rolname = ANY(%s)",
        [list(ROLES)],
    ).fetchall()
    attributes = {row[0]: row[1:] for row in rows}
    expected = (True, False, False, False, False, False)
    assert attributes == {role: expected for role in ROLES}


def test_roles_have_no_memberships(conn: psycopg.Connection) -> None:
    rows = conn.execute(
        "SELECT r.rolname, m.rolname FROM pg_auth_members am"
        " JOIN pg_roles r ON r.oid = am.roleid"
        " JOIN pg_roles m ON m.oid = am.member"
        " WHERE r.rolname = ANY(%(roles)s) OR m.rolname = ANY(%(roles)s)",
        {"roles": list(ROLES)},
    ).fetchall()
    assert rows == []


def test_public_has_no_database_or_schema_privileges(conn: psycopg.Connection) -> None:
    # Grantee 0 is PUBLIC. A NULL ACL means the built-in defaults still apply.
    rows = conn.execute(
        "SELECT acl.privilege_type FROM pg_database d,"
        " aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) acl"
        " WHERE d.datname = current_database() AND acl.grantee = 0"
        " UNION ALL "
        "SELECT acl.privilege_type FROM pg_namespace n,"
        " aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) acl"
        " WHERE n.nspname = 'public' AND acl.grantee = 0"
    ).fetchall()
    assert rows == []


@pytest.mark.parametrize("role", ROLES)
def test_only_migration_owner_can_create_in_public(
    settings: DatabaseSettings, role: str
) -> None:
    statement = sql.SQL("CREATE TABLE public.{} (id int)").format(
        sql.Identifier(f"st1_probe_{role}")
    )
    with connect(settings, role) as connection:
        try:
            if role == "migration_owner":
                connection.execute(statement)
            else:
                with pytest.raises(errors.InsufficientPrivilege):
                    connection.execute(statement)
        finally:
            connection.rollback()


def test_vector_extension_is_installed(conn: psycopg.Connection) -> None:
    row = conn.execute("SELECT 1 FROM pg_extension WHERE extname = 'vector'").fetchone()
    assert row == (1,)


@pytest.mark.parametrize(("role", "target"), FORBIDDEN_SET_ROLE)
def test_reader_cannot_set_role(
    settings: DatabaseSettings, role: str, target: str
) -> None:
    with connect(settings, role) as connection:
        with pytest.raises(errors.InsufficientPrivilege):
            connection.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(target)))
        connection.rollback()


def test_no_role_can_execute_large_object_functions(
    conn: psycopg.Connection,
) -> None:
    rows = conn.execute(
        "SELECT r.role, p.proname, has_function_privilege(r.role, p.oid, 'EXECUTE')"
        " FROM pg_proc p CROSS JOIN unnest(%s::text[]) AS r(role)"
        " WHERE p.pronamespace = 'pg_catalog'::regnamespace"
        r" AND (p.proname LIKE 'lo\_%%' OR p.proname IN ('loread', 'lowrite'))",
        [list(ROLES)],
    ).fetchall()
    assert {name for _, name, _ in rows} >= LARGE_OBJECT_FUNCTIONS
    assert sorted({(role, name) for role, name, allowed in rows if allowed}) == []


@pytest.mark.parametrize(
    ("function", "statement"),
    LARGE_OBJECT_WRITES,
    ids=[function for function, _ in LARGE_OBJECT_WRITES],
)
@pytest.mark.parametrize("role", ["analyst_reader", "commander_reader"])
def test_reader_cannot_write_large_objects(
    settings: DatabaseSettings, role: str, function: str, statement: str
) -> None:
    with connect(settings, role) as connection:
        try:
            with pytest.raises(
                errors.InsufficientPrivilege,
                match=f"permission denied for function {function}",
            ):
                connection.execute(statement)
        finally:
            connection.rollback()


@pytest.mark.parametrize("role", ROLES)
def test_role_cannot_create_temporary_tables(
    settings: DatabaseSettings, role: str
) -> None:
    with connect(settings, role) as connection:
        try:
            with pytest.raises(
                errors.InsufficientPrivilege,
                match="permission denied to create temporary tables",
            ):
                connection.execute("CREATE TEMP TABLE st2a_probe (id int)")
        finally:
            connection.rollback()


@pytest.mark.parametrize(
    "statements",
    STORE_SESSION_ID_ATTEMPTS.values(),
    ids=STORE_SESSION_ID_ATTEMPTS.keys(),
)
def test_checkpoint_writer_cannot_store_session_id(
    settings: DatabaseSettings, statements: tuple[str, ...]
) -> None:
    database = sql.Identifier(settings.postgres_db)
    *setup, attempt = statements
    with connect(settings, "checkpoint_writer") as connection:
        try:
            for statement in setup:
                connection.execute(statement)
            with pytest.raises(
                errors.InsufficientPrivilege,
                match='permission denied to set parameter "app.session_id"',
            ):
                connection.execute(sql.SQL(attempt).format(database=database))
        finally:
            connection.rollback()


def test_checkpoint_writer_can_alter_ordinary_setting(
    settings: DatabaseSettings,
) -> None:
    """Control: ALTER ROLE itself works, so the refusals above are about the name."""
    with connect(settings, "checkpoint_writer") as connection:
        try:
            cursor = connection.execute(
                "ALTER ROLE checkpoint_writer SET work_mem = '8MB'"
            )
            assert cursor.statusmessage == "ALTER ROLE"
        finally:
            connection.rollback()


def test_no_session_id_is_stored_in_role_settings(conn: psycopg.Connection) -> None:
    rows = conn.execute(
        "SELECT s.setrole, s.setdatabase, entry FROM pg_db_role_setting s,"
        " unnest(s.setconfig) AS entry"
        r" WHERE lower(entry) LIKE 'app.session\_id=%'"
    ).fetchall()
    assert rows == []


def test_settings_error_does_not_print_passwords(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    present, missing = ROLES[:-1], ROLES[-1]
    dummies = [f"{role[:3]}-dummy" for role in present]
    monkeypatch.delenv(f"{missing}_password".upper(), raising=False)
    for role, dummy in zip(present, dummies, strict=True):
        monkeypatch.setenv(f"{role}_password".upper(), dummy)
    with pytest.raises(ValidationError) as excinfo:
        DatabaseSettings(_env_file=None)
    message = str(excinfo.value)
    assert f"{missing}_password" in message
    assert "input_value" not in message
    assert not any(dummy in message for dummy in dummies)


# Run by the test below in its own pytest process, against a port nothing serves.
CONNECT_FAILURES = """
from test_roles import DatabaseSettings, connect


def test_default_password():
    connect(DatabaseSettings(_env_file=None), "analyst_reader")


def test_explicit_password():
    settings = DatabaseSettings(_env_file=None)
    other = settings.password_for("commander_reader")
    connect(settings, "analyst_reader", other)
"""


def test_connect_failure_traceback_does_not_print_passwords(tmp_path: Path) -> None:
    (tmp_path / "test_connect_failures.py").write_text(CONNECT_FAILURES)
    dummies = {f"{role}_password".upper(): f"zq{n}x" for n, role in enumerate(ROLES)}
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]  # free again, so nothing listens on it
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-vv", "-p", "no:cacheprovider"]
        + ["-c", os.devnull, f"--rootdir={tmp_path}", str(tmp_path)],
        # Not os.environ: a timeout traceback would print whatever is passed here.
        env=dummies
        | {
            "PATH": os.environ.get("PATH", ""),
            "POSTGRES_HOST": "127.0.0.1",
            "POSTGRES_PORT": str(closed_port),
            "PYTHONPATH": str(Path(__file__).parent),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTEST_ADDOPTS": "",
        },
        check=False,  # the child run is expected to fail
        capture_output=True,
        text=True,
        timeout=60,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1
    assert "2 failed" in output
    for test in ("test_default_password", "test_explicit_password"):
        summary = [
            line
            for line in output.splitlines()
            if line.startswith("FAILED") and test in line
        ]
        assert len(summary) == 1
        assert "OperationalError" in summary[0]
    assert "Connection refused" in output
    leaked = sorted(name for name, dummy in dummies.items() if dummy in output)
    assert leaked == []
