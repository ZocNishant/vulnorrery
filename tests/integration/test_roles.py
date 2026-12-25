"""Role bootstrap checks (M0.1 ST1) against the real Compose database.

These tests never skip: missing configuration or an unreachable database is a failure.
"""

from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from psycopg import errors, sql
from pydantic import SecretStr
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


class DatabaseSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=Path(__file__).parents[2] / ".env", extra="ignore"
    )

    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    postgres_db: str = "vulnorrery"
    migration_owner_password: SecretStr
    analyst_reader_password: SecretStr
    commander_reader_password: SecretStr
    ingestion_writer_password: SecretStr
    checkpoint_writer_password: SecretStr

    def password_for(self, role: str) -> str:
        return getattr(self, f"{role}_password").get_secret_value()


@pytest.fixture(scope="module")
def settings() -> DatabaseSettings:
    return DatabaseSettings()


def connect(
    settings: DatabaseSettings, role: str, password: str | None = None
) -> psycopg.Connection:
    return psycopg.connect(
        host=settings.postgres_host,
        port=settings.postgres_port,
        dbname=settings.postgres_db,
        user=role,
        password=settings.password_for(role) if password is None else password,
        connect_timeout=5,
    )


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
    wrong = settings.password_for(role) + "-wrong"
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
