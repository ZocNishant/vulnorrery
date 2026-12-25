"""Async session layer (M0.1 ST3b) against the real Compose database.

Pytest prints locals and arguments on failure, so no test holds a real password:
it stays a SecretStr, and direct connections go through the module's own creator,
which strips driver frames from its errors.
"""

import asyncio
import socket
import traceback
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import asyncpg
import pytest
import pytest_asyncio
from conftest import ROOT, DatabaseSettings
from pydantic import ValidationError
from sqlalchemy import event, text
from sqlalchemy.exc import InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.util import greenlet_spawn

from vulnorrery.core.config import RuntimeDatabaseSettings
from vulnorrery.db import session as session_module
from vulnorrery.db.session import Database

RUNTIME_ROLES = ("analyst_reader", "commander_reader", "checkpoint_writer")
CONTEXTS = ("analyst", "commander", "checkpoint")
DUMMY = "zq-dummy-secret"
SCOPE_AND_PID = text("SELECT current_setting('app.session_id', true), pg_backend_pid()")
INSERT = text(
    "INSERT INTO thread_checkpoints_stub"
    " (checkpoint_id, thread_id, session_id, role, payload)"
    " VALUES (:checkpoint_id, :thread_id, :session_id, 'tier1_analyst', '{}')"
)
COUNT = text("SELECT count(*) FROM thread_checkpoints_stub WHERE session_id = :sid")
DELETE = text("DELETE FROM thread_checkpoints_stub WHERE session_id = :sid")
SESSION_SCOPE = text("SELECT set_config('app.session_id', :sid, false)")


@pytest.fixture
def settings(migrated: DatabaseSettings) -> RuntimeDatabaseSettings:
    return RuntimeDatabaseSettings()


@asynccontextmanager
async def database(
    settings: RuntimeDatabaseSettings, **pool: float
) -> AsyncIterator[Database]:
    db = Database(settings, **pool)
    try:
        yield db
    finally:
        await db.dispose()


@pytest_asyncio.fixture
async def db(settings: RuntimeDatabaseSettings) -> AsyncIterator[Database]:
    async with database(settings) as instance:
        yield instance


@pytest_asyncio.fixture
async def single(settings: RuntimeDatabaseSettings) -> AsyncIterator[Database]:
    """One connection per engine, so every checkout reuses it if it survives."""
    async with database(settings, pool_size=1, max_overflow=0, pool_timeout=5) as db:
        yield db


def open_session(db: Database, context: str, session_id: uuid.UUID | None = None):
    if context == "checkpoint":
        return db.checkpoint_session(session_id or uuid.uuid4())
    return getattr(db, f"{context}_session")()


async def unscoped(db: Database) -> tuple[str, int]:
    """Scope and backend PID as the next checkout sees them, with nothing set."""
    async with db._checkpoint_engine.connect() as connection:
        row = (await connection.execute(SCOPE_AND_PID)).one()
    return row[0], row[1]


async def insert(session: AsyncSession, session_id: uuid.UUID) -> None:
    await session.execute(
        INSERT,
        {
            "checkpoint_id": uuid.uuid4(),
            "thread_id": uuid.uuid4(),
            "session_id": session_id,
        },
    )


async def count(db: Database, scope: uuid.UUID | str, session_id: uuid.UUID) -> int:
    """Rows of session_id visible to a transaction scoped as scope."""
    async with db.checkpoint_session(scope) as session:
        return await session.scalar(COUNT, {"sid": session_id})


@asynccontextmanager
async def committed_row(db: Database) -> AsyncIterator[uuid.UUID]:
    """A committed row belonging to a new session, deleted afterwards."""
    session_id = uuid.uuid4()
    try:
        async with db.checkpoint_session(session_id) as session:
            await insert(session, session_id)
        yield session_id
    finally:
        async with db.checkpoint_session(session_id) as session:
            await session.execute(DELETE, {"sid": session_id})


async def direct_connection(
    settings: RuntimeDatabaseSettings,
) -> asyncpg.Connection:
    """A checkpoint_writer connection with no pool and no pool hooks."""
    creator = session_module._creator(
        settings, "checkpoint_writer", settings.checkpoint_writer_password
    )
    return await creator()


# 1. Roles and separation


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("context", "role"), list(zip(CONTEXTS, RUNTIME_ROLES, strict=True))
)
async def test_context_runs_as_its_role(db: Database, context: str, role: str) -> None:
    async with open_session(db, context) as session:
        assert await session.scalar(text("SELECT current_user")) == role
        assert session.in_transaction()


@pytest.mark.asyncio
async def test_engines_and_pools_are_distinct(db: Database) -> None:
    engines = (db._analyst_engine, db._commander_engine, db._checkpoint_engine)
    assert len({id(engine) for engine in engines}) == 3
    assert len({id(engine.pool) for engine in engines}) == 3
    assert all(engine.sync_engine.hide_parameters for engine in engines)
    assert not any(engine.echo for engine in engines)


# 2. Scope does not survive check-in


@pytest.mark.asyncio
async def test_scope_is_empty_after_commit(single: Database) -> None:
    session_id = uuid.uuid4()
    async with single.checkpoint_session(session_id) as session:
        scope, pid = (await session.execute(SCOPE_AND_PID)).one()
    assert scope == str(session_id)
    assert await unscoped(single) == ("", pid)


@pytest.mark.asyncio
async def test_scope_is_empty_after_rollback(single: Database) -> None:
    pids = []
    with pytest.raises(RuntimeError, match="boom"):
        async with single.checkpoint_session(uuid.uuid4()) as session:
            pids.append((await session.execute(SCOPE_AND_PID)).one()[1])
            raise RuntimeError("boom")
    assert await unscoped(single) == ("", pids[0])


@pytest.mark.asyncio
async def test_committed_session_level_scope_is_cleared(single: Database) -> None:
    session_id = uuid.uuid4()
    async with single.checkpoint_session(session_id) as session:
        await session.execute(SESSION_SCOPE, {"sid": str(session_id)})
        pid = (await session.execute(SCOPE_AND_PID)).one()[1]
    assert await unscoped(single) == ("", pid)


@pytest.mark.asyncio
async def test_check_in_does_not_commit_unfinished_work(single: Database) -> None:
    session_id = uuid.uuid4()

    def check_in_mid_transaction() -> None:
        connection = single._checkpoint_engine.sync_engine.raw_connection()
        cursor = connection.cursor()
        cursor.execute(f"SELECT set_config('app.session_id', '{session_id}', true)")
        cursor.execute(
            "INSERT INTO thread_checkpoints_stub"
            " (checkpoint_id, thread_id, session_id, role, payload) VALUES"
            f" (gen_random_uuid(), gen_random_uuid(), '{session_id}',"
            " 'tier1_analyst', '{}')"
        )
        cursor.close()
        connection.close()  # the transaction is still open here

    try:
        await greenlet_spawn(check_in_mid_transaction)
        assert await count(single, session_id, session_id) == 0
    finally:
        async with single.checkpoint_session(session_id) as session:
            await session.execute(DELETE, {"sid": session_id})


# 3. Cancellation


@pytest.mark.asyncio
async def test_cancel_during_query_leaves_no_scope(
    single: Database, settings: RuntimeDatabaseSettings
) -> None:
    started: asyncio.Future[int] = asyncio.get_running_loop().create_future()

    async def work() -> None:
        async with single.checkpoint_session(uuid.uuid4()) as session:
            started.set_result((await session.execute(SCOPE_AND_PID)).one()[1])
            await session.execute(text("SELECT pg_sleep(30)"))

    monitor = await direct_connection(settings)
    task = asyncio.create_task(work())
    try:
        async with asyncio.timeout(10):
            pid = await started
            while not await monitor.fetchval(
                "SELECT count(*) FROM pg_stat_activity"
                " WHERE pid = $1 AND wait_event = 'PgSleep'",
                pid,
            ):
                await asyncio.sleep(0.02)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
    finally:
        task.cancel()
        await monitor.close()
    assert (await unscoped(single))[0] == ""


@pytest.mark.asyncio
async def test_cancel_during_other_await_leaves_no_scope(single: Database) -> None:
    started: asyncio.Future[int] = asyncio.get_running_loop().create_future()

    async def work() -> None:
        async with single.checkpoint_session(uuid.uuid4()) as session:
            started.set_result((await session.execute(SCOPE_AND_PID)).one()[1])
            await asyncio.sleep(30)

    task = asyncio.create_task(work())
    async with asyncio.timeout(10):
        pid = await started
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert await unscoped(single) == ("", pid)


# 4. A non-empty connection default


def inject_default(monkeypatch: pytest.MonkeyPatch, session_id: uuid.UUID) -> None:
    real_connect = asyncpg.connect

    async def connect_with_default(**kwargs):
        settings = {"app.session_id": str(session_id)}
        return await real_connect(**kwargs, server_settings=settings)

    monkeypatch.setattr(asyncpg, "connect", connect_with_default)


@pytest.mark.asyncio
async def test_connection_default_scope_is_overridden(
    settings: RuntimeDatabaseSettings,
    db: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with committed_row(db) as a:
        inject_default(monkeypatch, a)
        async with database(settings, pool_size=1, max_overflow=0) as fresh:
            # First use of the engine, so only the connect hook can have run.
            async with fresh._checkpoint_engine.connect() as connection:
                assert await connection.scalar(COUNT, {"sid": a}) == 0
                assert (await connection.execute(SCOPE_AND_PID)).one()[0] == ""
            assert await count(fresh, uuid.uuid4(), a) == 0
            assert await count(fresh, a, a) == 1


@pytest.mark.asyncio
async def test_control_connection_default_is_visible_without_hooks(
    settings: RuntimeDatabaseSettings,
    db: Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with committed_row(db) as a:
        inject_default(monkeypatch, a)
        connection = await direct_connection(settings)
        try:
            visible = await connection.fetchval(
                "SELECT count(*) FROM thread_checkpoints_stub WHERE session_id = $1",
                a,
            )
        finally:
            await connection.close()
    assert visible == 1


# 5. Failed cleanup


@pytest.mark.asyncio
async def test_failed_cleanup_discards_the_connection(
    single: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    session_id = uuid.uuid4()
    real_clear = session_module._clear_scope
    failures = []

    def fail_once(dbapi_connection) -> None:
        if not failures:
            failures.append(True)
            raise RuntimeError("cleanup failed")
        real_clear(dbapi_connection)

    async with single.checkpoint_session(session_id) as session:
        await session.execute(SESSION_SCOPE, {"sid": str(session_id)})
        old_pid = (await session.execute(SCOPE_AND_PID)).one()[1]
        monkeypatch.setattr(session_module, "_clear_scope", fail_once)

    assert failures == [True]
    scope, new_pid = await unscoped(single)
    assert scope == ""
    assert new_pid != old_pid


# 6. Isolation between sessions


@pytest.mark.asyncio
async def test_row_is_visible_only_to_its_session(db: Database) -> None:
    async with committed_row(db) as a:
        assert await count(db, uuid.uuid4(), a) == 0
        assert await count(db, a, a) == 1
        assert await count(db, str(a).upper(), a) == 1
        assert await count(db, uuid.UUID(str(a)), a) == 1


# 7. Invalid session IDs


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value",
    [
        "",
        "not-a-uuid",
        None,
        "{12345678-1234-5678-1234-567812345678}",
        "12345678123456781234567812345678",
        " 12345678-1234-5678-1234-567812345678",
        "0x" + "1" * 30,
        "urn:uuid:12345678-1234-5678-1234-567812345678",
        12345678,
    ],
)
async def test_invalid_session_id_never_reaches_the_pool(
    db: Database, value: object
) -> None:
    checkouts = []
    event.listen(
        db._checkpoint_engine.sync_engine,
        "checkout",
        lambda *_: checkouts.append(True),
    )
    with pytest.raises(ValueError) as excinfo:
        async with db.checkpoint_session(value):
            pytest.fail("the block must not run")
    assert str(excinfo.value) == "session_id is not a valid UUID"
    assert checkouts == []
    assert db._checkpoint_engine.pool.checkedin() == 0
    async with db.checkpoint_session(uuid.uuid4()):
        pass
    assert checkouts == [True]  # control: the listener does count


# 8. Commit and rollback


@pytest.mark.asyncio
async def test_success_commits(db: Database) -> None:
    async with committed_row(db) as a:
        assert await count(db, a, a) == 1


@pytest.mark.asyncio
async def test_exception_rolls_back(db: Database) -> None:
    a = uuid.uuid4()
    try:
        with pytest.raises(RuntimeError, match="boom"):
            async with db.checkpoint_session(a) as session:
                await insert(session, a)
                assert await session.scalar(COUNT, {"sid": a}) == 1
                raise RuntimeError("boom")
        assert await count(db, a, a) == 0
    finally:
        async with db.checkpoint_session(a) as session:
            await session.execute(DELETE, {"sid": a})


# 9. No reuse


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
async def test_session_cannot_be_used_after_exit(db: Database, context: str) -> None:
    async with open_session(db, context) as session:
        await session.execute(text("SELECT 1"))
    with pytest.raises(InvalidRequestError):
        await session.execute(text("SELECT 1"))


@pytest.mark.asyncio
@pytest.mark.parametrize("end", ["commit", "rollback"])
async def test_no_query_after_inner_end_of_transaction(db: Database, end: str) -> None:
    async with db.checkpoint_session(uuid.uuid4()) as session:
        await getattr(session, end)()
        with pytest.raises(InvalidRequestError):
            await session.execute(text("SELECT 1"))


# 10. Connection failures


def dummy_settings(**overrides) -> RuntimeDatabaseSettings:
    # Explicit, so that exported POSTGRES_* variables cannot redirect a test.
    values = {
        "postgres_host": "127.0.0.1",
        "postgres_port": 5432,
        "postgres_db": "vulnorrery",
    } | {f"{role}_password": DUMMY for role in RUNTIME_ROLES}
    return RuntimeDatabaseSettings(_env_file=None, **values | overrides)


async def connection_failure(
    settings: RuntimeDatabaseSettings, context: str
) -> BaseException:
    async with database(settings) as db:
        try:
            async with open_session(db, context) as session:
                await session.execute(text("SELECT 1"))
        except Exception as error:  # noqa: BLE001 - inspected by the caller
            return error
    pytest.fail("the connection did not fail")


def full_report(error: BaseException) -> str:
    """Every exception reachable from error, with frame locals.

    Walked by hand: TracebackException omits a suppressed __context__.
    """
    pending, seen, parts = [error], set(), []
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        formatted = traceback.TracebackException.from_exception(
            current, capture_locals=True
        )
        parts.extend(formatted.format(chain=False))
        pending += [current.__cause__, current.__context__]
    return "".join(parts)


def assert_sanitised(error: BaseException, context: str, cause: str) -> None:
    assert DUMMY not in full_report(error)
    assert error.__context__ is None
    assert error.__cause__ is None
    assert isinstance(error, ConnectionError)
    assert RUNTIME_ROLES[CONTEXTS.index(context)] in str(error)
    assert cause in str(error)


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
async def test_closed_port_failure_is_sanitised(context: str) -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]  # free again, so nothing listens on it
    error = await connection_failure(dummy_settings(postgres_port=port), context)
    assert_sanitised(error, context, "ConnectionRefusedError")


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
async def test_wrong_password_failure_is_sanitised(
    migrated: DatabaseSettings, context: str
) -> None:
    settings = dummy_settings(
        postgres_host=migrated.postgres_host,
        postgres_port=migrated.postgres_port,
        postgres_db=migrated.postgres_db,
    )
    error = await connection_failure(settings, context)
    assert_sanitised(error, context, "InvalidPasswordError")


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
async def test_driver_error_message_is_not_repeated(
    monkeypatch: pytest.MonkeyPatch, context: str
) -> None:
    async def fail(**kwargs):
        raise asyncpg.InternalClientError(f"state: {kwargs['password']}")

    monkeypatch.setattr(asyncpg, "connect", fail)
    error = await connection_failure(dummy_settings(), context)
    assert_sanitised(error, context, "InternalClientError")


@pytest.mark.asyncio
async def test_cancellation_while_connecting_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def cancel(**kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(asyncpg, "connect", cancel)
    async with database(dummy_settings()) as db:
        with pytest.raises(asyncio.CancelledError):
            async with db.checkpoint_session(uuid.uuid4()):
                pytest.fail("the block must not run")


@asynccontextmanager
async def silent_server() -> AsyncIterator[tuple[int, asyncio.Event]]:
    """A listener that accepts connections and never answers them."""
    accepted = asyncio.Event()
    writers = []

    def accept(_reader, writer) -> None:
        writers.append(writer)
        accepted.set()

    server = await asyncio.start_server(accept, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1], accepted
    finally:
        server.close()
        for writer in writers:
            writer.close()
        await server.wait_closed()


async def query(db: Database, context: str) -> None:
    async with open_session(db, context) as session:
        await session.execute(text("SELECT 1"))


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
async def test_outer_timeout_while_connecting_is_sanitised(context: str) -> None:
    async with (
        silent_server() as (port, accepted),
        database(dummy_settings(postgres_port=port)) as db,
    ):
        with pytest.raises(TimeoutError) as excinfo:
            async with asyncio.timeout(0.2):
                await query(db, context)
        assert accepted.is_set()  # it was cancelled while connecting
    assert DUMMY not in full_report(excinfo.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
async def test_task_cancel_while_connecting_is_sanitised(context: str) -> None:
    async with (
        silent_server() as (port, accepted),
        database(dummy_settings(postgres_port=port)) as db,
    ):
        task = asyncio.create_task(query(db, context))
        async with asyncio.timeout(3):
            await accepted.wait()
            task.cancel("message")
            with pytest.raises(asyncio.CancelledError) as excinfo:
                await task
    assert task.cancelled()
    assert excinfo.value.args == ("message",)
    assert DUMMY not in full_report(excinfo.value)


# 11. Settings


def test_settings_load_only_the_runtime_passwords(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB"):
        monkeypatch.delenv(name, raising=False)
    for name in ("POSTGRES", "MIGRATION_OWNER", "INGESTION_WRITER", *RUNTIME_ROLES):
        monkeypatch.setenv(f"{name.upper()}_PASSWORD", DUMMY)
    settings = RuntimeDatabaseSettings(_env_file=None)
    assert set(settings.model_dump()) == {
        "postgres_host",
        "postgres_port",
        "postgres_db",
        *(f"{role}_password" for role in RUNTIME_ROLES),
    }
    assert (settings.postgres_host, settings.postgres_port, settings.postgres_db) == (
        "127.0.0.1",
        5432,
        "vulnorrery",
    )
    assert DUMMY not in repr(settings)


@pytest.mark.parametrize("missing", RUNTIME_ROLES)
def test_settings_error_does_not_print_the_others(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    for role in RUNTIME_ROLES:
        monkeypatch.setenv(f"{role.upper()}_PASSWORD", DUMMY)
    monkeypatch.delenv(f"{missing.upper()}_PASSWORD")
    with pytest.raises(ValidationError) as excinfo:
        RuntimeDatabaseSettings(_env_file=None)
    message = str(excinfo.value)
    assert f"{missing}_password" in message
    assert "input_value" not in message
    assert DUMMY not in message


def test_settings_read_env_file_at_project_root() -> None:
    assert RuntimeDatabaseSettings.model_config["env_file"] == ROOT / ".env"
