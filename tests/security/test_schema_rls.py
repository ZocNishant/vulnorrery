"""Schema, grant and RLS checks for migration 0001 against the Compose database.

These tests never skip. They upgrade the database to head and never downgrade it,
and every behaviour test rolls its transaction back.
"""

import os
import shutil
import socket
import subprocess
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import psycopg
import pytest
from conftest import ROLES, DatabaseSettings, connect
from psycopg import errors, sql

ROOT = Path(__file__).parents[2]
LOOPBACK_HOSTS = ("127.0.0.1", "localhost")
# libpq variables that can send the connection elsewhere, whatever the host says.
REDIRECTING_VARIABLES = ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE")
ALEMBIC = (sys.executable, "-m", "alembic")

TABLES_WITH_RLS = (
    "asset_vulnerabilities",
    "document_chunks",
    "thread_checkpoints_stub",
)
TABLES_WITHOUT_RLS = ("demo_sessions", "conversation_threads")
CLEARANCE_TABLES = ("asset_vulnerabilities", "document_chunks")
INDEXES = (
    "alembic_version_pkc",
    "asset_vulnerabilities_pkey",
    "conversation_threads_pkey",
    "demo_sessions_pkey",
    "document_chunks_pkey",
    "thread_checkpoints_stub_pkey",
)
GRANTABLE_RELATIONS = (
    "alembic_version",
    *TABLES_WITH_RLS,
    *TABLES_WITHOUT_RLS,
    "v_open_findings",
)
RELATIONS = {*GRANTABLE_RELATIONS, *INDEXES}

# pg_get_expr / pg_get_constraintdef output, as Postgres 16 deparses it.
ROLE_VALUES = "(role = ANY (ARRAY['tier1_analyst'::text, 'tier3_commander'::text]))"
STATUS_VALUES = "(status = ANY (ARRAY['open'::text, 'remediated'::text]))"
ALL_TIERS = (
    "(clearance_level = ANY (ARRAY['public'::text, 'tier1_analyst'::text,"
    " 'tier3_commander'::text]))"
)
ANALYST_TIERS = "(clearance_level = ANY (ARRAY['public'::text, 'tier1_analyst'::text]))"
OWN_SESSION = "((session_id)::text = current_setting('app.session_id'::text, true))"

# (table, policy, permissive, roles, command, USING, WITH CHECK)
POLICIES = {
    policy
    for table in CLEARANCE_TABLES
    for policy in (
        (table, "analyst_select", "analyst_reader", "SELECT", ANALYST_TIERS, None),
        (table, "commander_select", "commander_reader", "SELECT", ALL_TIERS, None),
        (table, "ingestion_select", "ingestion_writer", "SELECT", ALL_TIERS, None),
        (table, "ingestion_insert", "ingestion_writer", "INSERT", None, ALL_TIERS),
        (table, "ingestion_update", "ingestion_writer", "UPDATE", ALL_TIERS, ALL_TIERS),
    )
} | {
    (
        "thread_checkpoints_stub",
        "checkpoint_session",
        "checkpoint_writer",
        "ALL",
        OWN_SESSION,
        OWN_SESSION,
    )
}

OWNER_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)
RUNTIME_GRANTS = {
    **{
        (relation, reader): ("SELECT",)
        for relation in (*CLEARANCE_TABLES, "v_open_findings")
        for reader in ("analyst_reader", "commander_reader")
    },
    **{
        (table, "ingestion_writer"): ("SELECT", "INSERT", "UPDATE")
        for table in CLEARANCE_TABLES
    },
    ("thread_checkpoints_stub", "checkpoint_writer"): (
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
    ),
}

CONSTRAINTS = {
    ("demo_sessions", "p", "PRIMARY KEY (session_id)"),
    ("demo_sessions", "c", f"CHECK ({ROLE_VALUES})"),
    ("conversation_threads", "p", "PRIMARY KEY (thread_id)"),
    (
        "conversation_threads",
        "f",
        "FOREIGN KEY (session_id) REFERENCES demo_sessions(session_id)",
    ),
    ("conversation_threads", "c", f"CHECK ({ROLE_VALUES})"),
    ("asset_vulnerabilities", "p", "PRIMARY KEY (id)"),
    ("asset_vulnerabilities", "c", f"CHECK ({STATUS_VALUES})"),
    ("asset_vulnerabilities", "c", f"CHECK ({ALL_TIERS})"),
    ("document_chunks", "p", "PRIMARY KEY (id)"),
    ("document_chunks", "c", f"CHECK ({ALL_TIERS})"),
    ("thread_checkpoints_stub", "p", "PRIMARY KEY (checkpoint_id)"),
    ("thread_checkpoints_stub", "c", f"CHECK ({ROLE_VALUES})"),
    ("alembic_version", "p", "PRIMARY KEY (version_num)"),
}

UUID, TEXT, TIME = "uuid", "text", "timestamp with time zone"
NEW_UUID = "gen_random_uuid()"
# table: ((column, type, not null, default or generation expression), ...)
COLUMNS = {
    "demo_sessions": (
        ("session_id", UUID, True, None),
        ("user_id", TEXT, True, None),
        ("role", TEXT, True, None),
        ("expires_at", TIME, True, None),
    ),
    "conversation_threads": (
        ("thread_id", UUID, True, None),
        ("session_id", UUID, True, None),
        ("user_id", TEXT, True, None),
        ("role", TEXT, True, None),
        ("created_at", TIME, True, "now()"),
    ),
    "asset_vulnerabilities": (
        ("id", UUID, True, NEW_UUID),
        ("asset_id", TEXT, True, None),
        ("cve_id", TEXT, True, None),
        ("status", TEXT, True, "'open'::text"),
        ("clearance_level", TEXT, True, None),
    ),
    "document_chunks": (
        ("id", UUID, True, NEW_UUID),
        ("document_id", TEXT, True, None),
        ("chunk_index", "integer", True, None),
        ("content", TEXT, True, None),
        ("embedding", "vector(1024)", False, None),
        ("tsv", "tsvector", False, "to_tsvector('english'::regconfig, content)"),
        ("clearance_level", TEXT, True, None),
    ),
    "thread_checkpoints_stub": (
        ("checkpoint_id", UUID, True, None),
        ("thread_id", UUID, True, None),
        ("session_id", UUID, True, None),
        ("role", TEXT, True, None),
        ("payload", "jsonb", True, None),
    ),
    "v_open_findings": tuple(
        (name, kind, False, None)
        for name, kind in (
            ("id", UUID),
            ("asset_id", TEXT),
            ("cve_id", TEXT),
            ("status", TEXT),
            ("clearance_level", TEXT),
        )
    ),
}

INSERTS = {
    "asset_vulnerabilities": (
        "INSERT INTO asset_vulnerabilities (asset_id, cve_id, clearance_level)"
        " VALUES ('st2b-probe', 'CVE-0000-0000', %(level)s)"
    ),
    "document_chunks": (
        "INSERT INTO document_chunks"
        " (document_id, chunk_index, content, clearance_level)"
        " VALUES ('st2b-probe', 0, 'probe content', %(level)s)"
    ),
}
INSERT_CHECKPOINT = (
    "INSERT INTO thread_checkpoints_stub"
    " (checkpoint_id, thread_id, session_id, role, payload)"
    " VALUES (gen_random_uuid(), gen_random_uuid(), %(session)s,"
    " 'tier1_analyst', '{}')"
)
SET_SESSION = "SELECT set_config('app.session_id', %s, true)"
RLS_DENIED = "row-level security policy"
GRANT_DENIED = "permission denied"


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


@pytest.fixture(scope="module")
def migrated() -> DatabaseSettings:
    settings = DatabaseSettings()
    upgrade_to_head(settings)
    return settings


@pytest.fixture
def catalog(migrated: DatabaseSettings) -> Iterator[psycopg.Connection]:
    with connect(migrated, "analyst_reader") as connection:
        yield connection


@contextmanager
def rolled_back(settings: DatabaseSettings, role: str) -> Iterator[psycopg.Connection]:
    """A connection with an open transaction that is always rolled back."""
    with connect(settings, role) as connection:
        # Opens the transaction, so that nested transaction() blocks are savepoints.
        # The timeout stops an idle local session from hanging the ALTER TABLE tests.
        connection.execute("SET LOCAL lock_timeout = '5s'")
        try:
            yield connection
        finally:
            connection.rollback()


@contextmanager
def refused(
    connection: psycopg.Connection, error: type[psycopg.Error], match: str
) -> Iterator[None]:
    """Expect an error, undoing only the failed statement."""
    with pytest.raises(error, match=match), connection.transaction():
        yield


def count(connection: psycopg.Connection, relation: str) -> int:
    query = sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(relation))
    return connection.execute(query).fetchone()[0]


# Running Alembic


@pytest.mark.parametrize(
    "host", ["db.example.invalid", "192.0.2.1", "0.0.0.0", "", "::1"]
)
def test_upgrade_refuses_a_host_that_is_not_loopback(
    monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: calls.append(a))
    settings = DatabaseSettings().model_copy(update={"postgres_host": host})
    with pytest.raises(pytest.fail.Exception, match="POSTGRES_HOST=.* is remote"):
        upgrade_to_head(settings)
    assert calls == []


@pytest.mark.parametrize("variable", ["PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE"])
def test_upgrade_refuses_a_libpq_redirect(
    monkeypatch: pytest.MonkeyPatch, variable: str
) -> None:
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: calls.append(a))
    monkeypatch.setenv(variable, "zq-redirect-value")
    settings = DatabaseSettings().model_copy(update={"postgres_host": "127.0.0.1"})
    with pytest.raises(pytest.fail.Exception, match=f"{variable} is set") as excinfo:
        upgrade_to_head(settings)
    assert "zq-redirect-value" not in str(excinfo.value)
    assert calls == []


def run_isolated_alembic(
    tmp_path: Path, env: dict[str, str], *args: str
) -> subprocess.CompletedProcess[str]:
    """Run a copy of the migration setup, so that the real .env is out of reach."""
    shutil.copy(ROOT / "alembic.ini", tmp_path)
    shutil.copytree(ROOT / "migrations", tmp_path / "migrations")
    return subprocess.run(
        [*ALEMBIC, *args],
        cwd=tmp_path,
        # Not os.environ: a timeout traceback would print whatever is passed here.
        env=env | {"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1"},
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_alembic_without_its_password_fails_and_prints_no_secret(
    tmp_path: Path,
) -> None:
    others = [role for role in ROLES if role != "migration_owner"]
    in_env = {f"{role}_password".upper(): f"zqenv{n}" for n, role in enumerate(others)}
    in_file = {
        f"{role}_password".upper(): f"zqfile{n}" for n, role in enumerate(others)
    }
    in_env["POSTGRES_PASSWORD"] = "zqenvsuper"
    in_file["POSTGRES_PASSWORD"] = "zqfilesuper"
    (tmp_path / ".env").write_text(
        "".join(f"{name}={value}\n" for name, value in in_file.items())
    )
    with socket.socket() as server:  # stands in for Postgres, to see any connection
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.setblocking(False)
        target = {
            "POSTGRES_HOST": "127.0.0.1",
            "POSTGRES_PORT": str(server.getsockname()[1]),
        }
        result = run_isolated_alembic(tmp_path, in_env | target, "upgrade", "head")
        with pytest.raises(BlockingIOError):
            server.accept()
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "migration_owner_password" in output
    assert "Field required" in output
    # pydantic truncates the input it prints, which can hide a leak of the values.
    assert "input_value" not in output
    secrets = [*in_env.values(), *in_file.values()]
    assert [secret for secret in secrets if secret in output] == []


def test_alembic_offline_mode_fails_with_a_clear_message(tmp_path: Path) -> None:
    env = {"MIGRATION_OWNER_PASSWORD": "zqdummy", "POSTGRES_PORT": "1"}
    result = run_isolated_alembic(tmp_path, env, "upgrade", "head", "--sql")
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "Offline mode is not supported" in output
    assert "CREATE TABLE" not in output
    assert "zqdummy" not in output


# Catalog


def test_public_schema_holds_exactly_the_expected_relations(
    catalog: psycopg.Connection,
) -> None:
    rows = catalog.execute(
        "SELECT relname, pg_get_userbyid(relowner) FROM pg_class"
        " WHERE relnamespace = 'public'::regnamespace"
    ).fetchall()
    assert dict(rows) == {relation: "migration_owner" for relation in RELATIONS}


def test_public_schema_has_no_functions_of_its_own(
    catalog: psycopg.Connection,
) -> None:
    # Functions and procedures; an extension's members (vector's) have deptype 'e'.
    rows = catalog.execute(
        "SELECT p.oid::regprocedure::text FROM pg_proc p"
        " WHERE p.pronamespace = 'public'::regnamespace AND NOT EXISTS ("
        "SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass"
        " AND d.objid = p.oid AND d.deptype = 'e')"
    ).fetchall()
    assert rows == []


def test_row_level_security_flags(catalog: psycopg.Connection) -> None:
    rows = catalog.execute(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE relnamespace = 'public'::regnamespace AND relname = ANY(%s)",
        [[*TABLES_WITH_RLS, *TABLES_WITHOUT_RLS]],
    ).fetchall()
    assert {name: flags for name, *flags in rows} == {
        **{table: [True, True] for table in TABLES_WITH_RLS},
        **{table: [False, False] for table in TABLES_WITHOUT_RLS},
    }


def test_policy_set_is_exact(catalog: psycopg.Connection) -> None:
    rows = catalog.execute(
        "SELECT tablename, policyname, permissive, roles::text[], cmd, qual,"
        " with_check FROM pg_policies"
    ).fetchall()
    assert sorted(
        (table, name, permissive, tuple(roles), cmd, using, check)
        for table, name, permissive, roles, cmd, using, check in rows
    ) == sorted(
        (table, f"{table}_{name}", "PERMISSIVE", (role,), cmd, using, check)
        for table, name, role, cmd, using, check in POLICIES
    )


def test_relation_grant_set_is_exact(catalog: psycopg.Connection) -> None:
    # A NULL ACL means the built-in defaults; grantee 0 is PUBLIC.
    rows = catalog.execute(
        "SELECT c.relname,"
        " CASE acl.grantee WHEN 0 THEN 'PUBLIC'"
        " ELSE pg_get_userbyid(acl.grantee) END,"
        " acl.privilege_type, acl.is_grantable"
        " FROM pg_class c,"
        " aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) acl"
        " WHERE c.relnamespace = 'public'::regnamespace AND c.relkind <> 'i'"
    ).fetchall()
    expected = [
        (relation, "migration_owner", privilege, False)
        for relation in GRANTABLE_RELATIONS
        for privilege in OWNER_PRIVILEGES
    ] + [
        (relation, role, privilege, False)
        for (relation, role), privileges in RUNTIME_GRANTS.items()
        for privilege in privileges
    ]
    assert sorted(rows) == sorted(expected)


def test_there_are_no_column_grants_or_default_privileges(
    catalog: psycopg.Connection,
) -> None:
    columns = catalog.execute(
        "SELECT c.relname, a.attname FROM pg_attribute a"
        " JOIN pg_class c ON c.oid = a.attrelid"
        " WHERE c.relnamespace = 'public'::regnamespace AND a.attacl IS NOT NULL"
    ).fetchall()
    assert columns == []
    assert catalog.execute("SELECT * FROM pg_default_acl").fetchall() == []


def test_view_is_security_invoker(catalog: psycopg.Connection) -> None:
    row = catalog.execute(
        "SELECT relkind, reloptions FROM pg_class"
        " WHERE oid = 'public.v_open_findings'::regclass"
    ).fetchone()
    assert row == ("v", ["security_invoker=true"])


def test_constraint_set_is_exact(catalog: psycopg.Connection) -> None:
    rows = catalog.execute(
        "SELECT c.relname, o.contype, pg_get_constraintdef(o.oid)"
        " FROM pg_constraint o JOIN pg_class c ON c.oid = o.conrelid"
        " WHERE c.relnamespace = 'public'::regnamespace"
    ).fetchall()
    assert sorted(rows) == sorted(CONSTRAINTS)


def test_columns_are_as_designed(catalog: psycopg.Connection) -> None:
    rows = catalog.execute(
        "SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod),"
        " a.attnotnull, pg_get_expr(d.adbin, d.adrelid)"
        " FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid"
        " LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum"
        " WHERE c.relnamespace = 'public'::regnamespace AND c.relname = ANY(%s)"
        " AND a.attnum > 0 AND NOT a.attisdropped ORDER BY c.relname, a.attnum",
        [list(COLUMNS)],
    ).fetchall()
    columns: dict[str, list[tuple]] = {}
    for table, *column in rows:
        columns.setdefault(table, []).append(tuple(column))
    assert columns == {table: list(expected) for table, expected in COLUMNS.items()}


# Behaviour


@pytest.mark.parametrize("table", CLEARANCE_TABLES)
def test_ingestion_writer_can_write_but_not_delete(
    migrated: DatabaseSettings, table: str
) -> None:
    name = sql.Identifier(table)
    with rolled_back(migrated, "ingestion_writer") as connection:
        before = count(connection, table)
        for level in ("public", "tier1_analyst", "tier3_commander"):
            connection.execute(INSERTS[table], {"level": level})
        assert count(connection, table) == before + 3
        updated = connection.execute(
            sql.SQL(
                "UPDATE {} SET clearance_level = 'tier3_commander'"
                " WHERE clearance_level = 'public'"
            ).format(name)
        )
        assert updated.rowcount >= 1
        with refused(connection, errors.InsufficientPrivilege, GRANT_DENIED):
            connection.execute(sql.SQL("DELETE FROM {}").format(name))


@pytest.mark.parametrize("table", CLEARANCE_TABLES)
def test_invalid_clearance_level_is_rejected(
    migrated: DatabaseSettings, table: str
) -> None:
    # RLS WITH CHECK is evaluated before the CHECK constraint and refuses first.
    with (
        rolled_back(migrated, "ingestion_writer") as connection,
        refused(connection, errors.InsufficientPrivilege, RLS_DENIED),
    ):
        connection.execute(INSERTS[table], {"level": "secret"})
    with rolled_back(migrated, "migration_owner") as connection:
        # With RLS out of the way, the CHECK constraint refuses it on its own.
        connection.execute(
            sql.SQL("ALTER TABLE {} NO FORCE ROW LEVEL SECURITY").format(
                sql.Identifier(table)
            )
        )
        with refused(connection, errors.CheckViolation, "clearance_level_check"):
            connection.execute(INSERTS[table], {"level": "secret"})


def test_view_returns_only_open_findings(migrated: DatabaseSettings) -> None:
    with rolled_back(migrated, "migration_owner") as connection:
        connection.execute(
            "ALTER TABLE asset_vulnerabilities NO FORCE ROW LEVEL SECURITY"
        )
        connection.execute(
            "INSERT INTO asset_vulnerabilities"
            " (asset_id, cve_id, status, clearance_level) VALUES"
            " ('st2b-view', 'CVE-0000-0001', 'open', 'public'),"
            " ('st2b-view', 'CVE-0000-0002', 'remediated', 'public')"
        )
        rows = connection.execute(
            "SELECT cve_id FROM v_open_findings WHERE asset_id = 'st2b-view'"
        ).fetchall()
    assert rows == [("CVE-0000-0001",)]


def test_checkpoint_writer_is_confined_to_its_session(
    migrated: DatabaseSettings,
) -> None:
    table = "thread_checkpoints_stub"
    mine, other = str(uuid.uuid4()), str(uuid.uuid4())
    with rolled_back(migrated, "checkpoint_writer") as connection:
        connection.execute(SET_SESSION, [mine])
        connection.execute(INSERT_CHECKPOINT, {"session": mine})
        assert count(connection, table) == 1
        for session in (other, ""):
            connection.execute(SET_SESSION, [session])
            assert count(connection, table) == 0
            assert connection.execute(f"DELETE FROM {table}").rowcount == 0

        connection.execute(SET_SESSION, [mine])
        with refused(connection, errors.InsufficientPrivilege, RLS_DENIED):
            connection.execute(INSERT_CHECKPOINT, {"session": other})
        with refused(connection, errors.InsufficientPrivilege, RLS_DENIED):
            connection.execute(f"UPDATE {table} SET session_id = %s", [other])

        updated = connection.execute(f"""UPDATE {table} SET payload = '{{"n": 1}}'""")
        assert updated.rowcount == 1
        assert connection.execute(f"DELETE FROM {table}").rowcount == 1


def test_unscoped_checkpoint_connection_sees_and_writes_nothing(
    migrated: DatabaseSettings,
) -> None:
    with rolled_back(migrated, "checkpoint_writer") as connection:
        assert count(connection, "thread_checkpoints_stub") == 0
        with refused(connection, errors.InsufficientPrivilege, RLS_DENIED):
            connection.execute(INSERT_CHECKPOINT, {"session": str(uuid.uuid4())})


@pytest.mark.parametrize("table", TABLES_WITH_RLS)
def test_force_rls_applies_to_the_owner(migrated: DatabaseSettings, table: str) -> None:
    statement = INSERTS.get(table, INSERT_CHECKPOINT)
    params = {"level": "public", "session": str(uuid.uuid4())}
    alter = sql.SQL("ALTER TABLE {} {} ROW LEVEL SECURITY")
    name = sql.Identifier(table)
    with rolled_back(migrated, "migration_owner") as connection:
        connection.execute(alter.format(name, sql.SQL("NO FORCE")))
        connection.execute(statement, params)
        assert count(connection, table) >= 1
        connection.execute(alter.format(name, sql.SQL("FORCE")))
        assert count(connection, table) == 0
        with refused(connection, errors.InsufficientPrivilege, RLS_DENIED):
            connection.execute(statement, params)
