"""Async database access for the three runtime logins (M0.1).

Each login has its own engine and pool, and row-level security follows
current_user. Checkpoint access is further scoped by app.session_id.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager

import asyncpg
from pydantic import SecretStr
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import PoolResetState

from vulnorrery.core.config import RuntimeDatabaseSettings

CONNECT_TIMEOUT_SECONDS = 5
# Not RESET: that restores the connection default, which may not be empty.
CLEAR_SCOPE = "SELECT set_config('app.session_id', '', false)"
SET_SCOPE = text("SELECT set_config('app.session_id', :sid, true)")


class DatabaseConnectionError(ConnectionError):
    """A connection failed. Carries the role and the cause's type, nothing else."""


def _creator(
    settings: RuntimeDatabaseSettings, role: str, password: SecretStr
) -> Callable[[], Awaitable[asyncpg.Connection]]:
    async def connect() -> asyncpg.Connection:
        cancelled = None
        try:
            return await asyncpg.connect(
                host=settings.postgres_host,
                port=settings.postgres_port,
                user=role,
                password=password.get_secret_value(),
                database=settings.postgres_db,
                timeout=CONNECT_TIMEOUT_SECONDS,
            )
        except asyncio.CancelledError as error:
            cancelled = error.args  # keeps a cancel message
        except Exception as error:  # noqa: BLE001 - any driver failure
            cause = type(error).__name__
        # Raised outside the except blocks, so the driver's error and its frames,
        # which hold the password, are not attached.
        if cancelled is not None:
            raise asyncio.CancelledError(*cancelled)
        raise DatabaseConnectionError(f"{role} could not connect: {cause}")

    return connect


def _scope(session_id: object) -> str:
    """The canonical form of a UUID or of its hyphenated string, any case.

    uuid.UUID() alone accepts loose strings and can read them as another UUID.
    """
    if isinstance(session_id, uuid.UUID):
        return str(session_id)
    if isinstance(session_id, str):
        try:
            canonical = str(uuid.UUID(session_id))
        except ValueError:
            canonical = None
        if canonical == session_id.lower():
            return canonical
    raise ValueError("session_id is not a valid UUID")


def _clear_scope(dbapi_connection) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute(CLEAR_SCOPE)
    cursor.close()
    dbapi_connection.commit()


def _clear_scope_on_connect(dbapi_connection, _record) -> None:
    _clear_scope(dbapi_connection)


def _clear_scope_on_reset(dbapi_connection, _record, state: PoolResetState) -> None:
    if state.terminate_only or not state.asyncio_safe:
        return
    # First, so that the commit below cannot save a caller's unfinished work.
    dbapi_connection.rollback()
    _clear_scope(dbapi_connection)


@asynccontextmanager
async def _transaction(
    sessions: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with sessions() as session, session.begin():
        yield session


class Database:
    """The runtime engines. Build one per application and dispose of it."""

    def __init__(
        self,
        settings: RuntimeDatabaseSettings,
        *,
        pool_size: int = 5,
        max_overflow: int = 5,
        pool_timeout: float = 10,
    ) -> None:
        def engine(role: str, password: SecretStr) -> AsyncEngine:
            return create_async_engine(
                "postgresql+asyncpg://",  # async_creator supplies the parameters
                async_creator=_creator(settings, role, password),
                pool_size=pool_size,
                max_overflow=max_overflow,
                pool_timeout=pool_timeout,
                hide_parameters=True,  # driver messages may still quote values
                echo=False,
            )

        def sessions(bind: AsyncEngine) -> async_sessionmaker[AsyncSession]:
            # close_resets_only=False: a session is unusable once closed.
            return async_sessionmaker(bind, close_resets_only=False)

        self._analyst_engine = engine(
            "analyst_reader", settings.analyst_reader_password
        )
        self._commander_engine = engine(
            "commander_reader", settings.commander_reader_password
        )
        self._checkpoint_engine = engine(
            "checkpoint_writer", settings.checkpoint_writer_password
        )
        checkpoint_pool = self._checkpoint_engine.sync_engine
        event.listen(checkpoint_pool, "connect", _clear_scope_on_connect)
        event.listen(checkpoint_pool, "reset", _clear_scope_on_reset)

        self._analyst_sessions = sessions(self._analyst_engine)
        self._commander_sessions = sessions(self._commander_engine)
        self._checkpoint_sessions = sessions(self._checkpoint_engine)

    def analyst_session(self) -> AbstractAsyncContextManager[AsyncSession]:
        """A transaction as analyst_reader."""
        return _transaction(self._analyst_sessions)

    def commander_session(self) -> AbstractAsyncContextManager[AsyncSession]:
        """A transaction as commander_reader."""
        return _transaction(self._commander_sessions)

    @asynccontextmanager
    async def checkpoint_session(
        self, session_id: uuid.UUID | str
    ) -> AsyncIterator[AsyncSession]:
        """A transaction as checkpoint_writer, scoped to session_id.

        Commits on normal exit and rolls back on an exception. Catching a database
        error inside the block and then exiting normally still loses the work,
        because Postgres turns that COMMIT into a rollback.
        """
        scope = _scope(session_id)
        async with _transaction(self._checkpoint_sessions) as session:
            await session.execute(SET_SCOPE, {"sid": scope})
            yield session

    async def dispose(self) -> None:
        await self._analyst_engine.dispose()
        await self._commander_engine.dispose()
        await self._checkpoint_engine.dispose()
