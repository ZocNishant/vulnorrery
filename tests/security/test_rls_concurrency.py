"""Spec M0.1 Test 4: no cross-tier or cross-session leak over small shared pools."""

import asyncio
import uuid
from collections import defaultdict

import pytest
from conftest import SEEDED_CHUNKS, SEEDED_FINDINGS, TIERS, Disposable, connect
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vulnorrery.db.session import Database

TASKS = 20
ROUNDS = 5
POOL_SIZE = 2
KINDS = ("analyst", "commander", "checkpoint")
ROWS_PER_SESSION = 2
# Unfiltered on purpose: row-level security alone decides what comes back.
READER_QUERY = text(
    "SELECT 'asset_vulnerabilities', id FROM asset_vulnerabilities"
    " UNION ALL SELECT 'document_chunks', id FROM document_chunks"
    " UNION ALL SELECT 'v_open_findings', id FROM v_open_findings"
)
CHECKPOINT_QUERY = text(
    "SELECT 'thread_checkpoints_stub', checkpoint_id FROM thread_checkpoints_stub"
)
PID = text("SELECT pg_backend_pid()")
HOLD = text("SELECT pg_sleep(0.05)")
SCOPE_AND_PID = text("SELECT current_setting('app.session_id', true), pg_backend_pid()")
COUNT = text("SELECT count(*) FROM thread_checkpoints_stub")


def reader_rows(tiers: tuple[str, ...]) -> set[tuple[str, uuid.UUID]]:
    findings = {
        ("asset_vulnerabilities", SEEDED_FINDINGS[tier, status])
        for tier in tiers
        for status in ("open", "remediated")
    }
    chunks = {("document_chunks", SEEDED_CHUNKS[tier]) for tier in tiers}
    view = {("v_open_findings", SEEDED_FINDINGS[tier, "open"]) for tier in tiers}
    return findings | chunks | view


def commit_checkpoints(seeded: Disposable, rows: dict) -> None:
    """Committed without the code under test, before any task starts."""
    with connect(seeded.settings, "checkpoint_writer") as connection:
        for session_id, checkpoint_ids in rows.items():
            with connection.transaction():
                connection.execute(
                    "SELECT set_config('app.session_id', %s, true)", [str(session_id)]
                )
                for checkpoint_id in checkpoint_ids:
                    connection.execute(
                        "INSERT INTO thread_checkpoints_stub"
                        " (checkpoint_id, thread_id, session_id, role, payload)"
                        " VALUES (%s, gen_random_uuid(), %s, 'tier1_analyst', '{}')",
                        [checkpoint_id, session_id],
                    )


def stored_checkpoints(seeded: Disposable, session_id: uuid.UUID) -> set[uuid.UUID]:
    with connect(seeded.settings, "checkpoint_writer") as connection:
        connection.execute(
            "SELECT set_config('app.session_id', %s, true)", [str(session_id)]
        )
        rows = connection.execute(
            "SELECT checkpoint_id FROM thread_checkpoints_stub"
        ).fetchall()
    return {row[0] for row in rows}


async def read(session: AsyncSession, kind: str) -> list[tuple[str, uuid.UUID]]:
    query = CHECKPOINT_QUERY if kind == "checkpoint" else READER_QUERY
    return sorted(tuple(row) for row in await session.execute(query))


@pytest.mark.asyncio
async def test_concurrent_tasks_see_only_their_own_rows(seeded: Disposable) -> None:
    sessions = {n: uuid.uuid4() for n in range(TASKS) if KINDS[n % 3] == "checkpoint"}
    committed = {
        session_id: {uuid.uuid4() for _ in range(ROWS_PER_SESSION)}
        for session_id in sessions.values()
    }
    commit_checkpoints(seeded, committed)
    reader_expected = {
        "analyst": reader_rows(TIERS[:2]),
        "commander": reader_rows(TIERS),
    }

    gate = asyncio.Barrier(TASKS)
    open_now: dict[int, str] = {}  # task -> kind, while its transaction is open
    overlaps: set[str] = set()
    completed: list[tuple[int, int]] = []
    served: dict[str, dict[int, set[int]]] = {
        kind: defaultdict(set) for kind in KINDS
    }  # kind -> PID -> tasks
    # Three engines of POOL_SIZE: at most 6 transactions are open, the rest queue.
    db = Database(seeded.runtime, pool_size=POOL_SIZE, max_overflow=0, pool_timeout=30)

    def note_overlaps() -> None:
        kinds = list(open_now.values())
        # Each checkpoint task has its own session ID, so two tasks are two sessions.
        if kinds.count("checkpoint") >= 2:
            overlaps.add("two checkpoint sessions")
        if {"analyst", "commander"} <= set(kinds):
            overlaps.add("analyst and commander")

    async def work(n: int) -> None:
        kind = KINDS[n % 3]
        if kind == "checkpoint":
            expected = sorted(
                ("thread_checkpoints_stub", i) for i in committed[sessions[n]]
            )
        else:
            expected = sorted(reader_expected[kind])
        assert expected
        await gate.wait()  # outside any transaction, so it cannot starve a pool
        for round_number in range(ROUNDS):
            context = (
                db.checkpoint_session(sessions[n])
                if kind == "checkpoint"
                else getattr(db, f"{kind}_session")()
            )
            async with context as session:
                before = await read(session, kind)
                pid = await session.scalar(PID)
                open_now[n] = kind
                note_overlaps()
                await session.execute(HOLD)
                after = await read(session, kind)
                del open_now[n]
            assert before == expected, f"task {n} ({kind}), round {round_number}"
            assert after == expected, f"task {n} ({kind}), round {round_number}"
            served[kind][pid].add(n)
            completed.append((n, round_number))

    try:
        async with asyncio.timeout(45):
            async with asyncio.TaskGroup() as tasks:
                for n in range(TASKS):
                    tasks.create_task(work(n))

            assert sorted(completed) == [
                (n, r) for n in range(TASKS) for r in range(ROUNDS)
            ]
            assert overlaps == {"two checkpoint sessions", "analyst and commander"}
            for kind in KINDS:
                assert len(served[kind]) <= POOL_SIZE, kind
                # A PID that served several tasks; for checkpoint, several sessions.
                assert any(len(users) > 1 for users in served[kind].values()), kind

            # Both checkpoint connections at once, with no scope.
            engine = db._checkpoint_engine
            async with engine.connect() as first, engine.connect() as second:
                pids = set()
                for connection in (first, second):
                    scope, pid = (await connection.execute(SCOPE_AND_PID)).one()
                    pids.add(pid)
                    assert scope == ""
                    assert await connection.scalar(COUNT) == 0
                assert pids == set(served["checkpoint"])
                for session_id, checkpoint_ids in committed.items():
                    assert stored_checkpoints(seeded, session_id) == checkpoint_ids
    finally:
        await db.dispose()
