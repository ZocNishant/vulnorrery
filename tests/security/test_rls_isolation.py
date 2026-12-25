"""Spec M0.1 Tests 1-3 against a disposable, seeded Postgres.

Readers go through the Database class. What is stored is read back as
ingestion_writer, which sees every tier.
"""

from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager

import asyncpg
import pytest
import pytest_asyncio
from conftest import (
    ROLES,
    SEEDED_CHUNK_ROWS,
    SEEDED_CHUNKS,
    SEEDED_FINDING_ROWS,
    SEEDED_FINDINGS,
    TIERS,
    Disposable,
    connect,
)
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vulnorrery.db.session import Database

READER_TIERS = {"analyst": TIERS[:2], "commander": TIERS}
RELATIONS = ("asset_vulnerabilities", "document_chunks", "v_open_findings")
# The rows with these IDs are visible to both readers, through the view too.
TARGETS = {
    "asset_vulnerabilities": SEEDED_FINDINGS["public", "open"],
    "document_chunks": SEEDED_CHUNKS["public"],
    "v_open_findings": SEEDED_FINDINGS["public", "open"],
}
FINDING_WRITES = {
    "INSERT": "INSERT INTO {} (asset_id, cve_id, clearance_level)"
    " VALUES ('intruder', 'CVE-0000-0000', 'public')",
    "UPDATE": "UPDATE {} SET cve_id = 'CVE-0000-0000' WHERE id = :id",
    "DELETE": "DELETE FROM {} WHERE id = :id",
}
CHUNK_WRITES = {
    "INSERT": "INSERT INTO {} (document_id, chunk_index, content, clearance_level)"
    " VALUES ('intruder', 0, 'intruder', 'public')",
    "UPDATE": "UPDATE {} SET content = 'intruder' WHERE id = :id",
    "DELETE": "DELETE FROM {} WHERE id = :id",
}


def expected_ids(reader: str, relation: str) -> set:
    tiers = READER_TIERS[reader]
    if relation == "document_chunks":
        return {SEEDED_CHUNKS[tier] for tier in tiers}
    statuses = ("open",) if relation == "v_open_findings" else ("open", "remediated")
    return {SEEDED_FINDINGS[tier, status] for tier in tiers for status in statuses}


def assert_seed_is_intact(seeded: Disposable) -> None:
    """Every seeded row, and nothing else, with its values unchanged."""
    with connect(seeded.settings, "ingestion_writer") as connection:
        findings = connection.execute(
            "SELECT id, asset_id, cve_id, status, clearance_level"
            " FROM asset_vulnerabilities"
        ).fetchall()
        chunks = connection.execute(
            "SELECT id, document_id, chunk_index, content, clearance_level"
            " FROM document_chunks"
        ).fetchall()
    assert sorted(findings) == sorted(SEEDED_FINDING_ROWS)
    assert sorted(chunks) == sorted(SEEDED_CHUNK_ROWS)


@pytest_asyncio.fixture
async def db(seeded: Disposable) -> AsyncIterator[Database]:
    instance = Database(seeded.runtime)
    try:
        yield instance
    finally:
        await instance.dispose()


def reader_session(
    db: Database, reader: str
) -> AbstractAsyncContextManager[AsyncSession]:
    return getattr(db, f"{reader}_session")()


async def refusal(db: Database, reader: str, statement: str, params=None) -> str:
    """The server's message for a statement that must be refused for privilege."""
    with pytest.raises(DBAPIError) as excinfo:
        async with reader_session(db, reader) as session:
            await session.execute(text(statement), params or {})
    cause = excinfo.value.driver_exception
    assert isinstance(cause, asyncpg.InsufficientPrivilegeError)
    assert cause.sqlstate == "42501"
    return cause.message


# Tests 1 and 2: what each reader sees


@pytest.mark.asyncio
@pytest.mark.parametrize("relation", RELATIONS)
@pytest.mark.parametrize("reader", READER_TIERS)
async def test_reader_sees_exactly_its_tiers(
    seeded: Disposable, db: Database, reader: str, relation: str
) -> None:
    assert_seed_is_intact(seeded)
    async with reader_session(db, reader) as session:
        ids = (await session.scalars(text(f"SELECT id FROM {relation}"))).all()
    assert sorted(ids) == sorted(expected_ids(reader, relation))


# Test 3: writes and role changes


@pytest.mark.asyncio
@pytest.mark.parametrize("command", ["INSERT", "UPDATE", "DELETE"])
@pytest.mark.parametrize("relation", RELATIONS)
@pytest.mark.parametrize("reader", READER_TIERS)
async def test_reader_cannot_write(
    seeded: Disposable, db: Database, reader: str, relation: str, command: str
) -> None:
    writes = CHUNK_WRITES if relation == "document_chunks" else FINDING_WRITES
    params = None if command == "INSERT" else {"id": TARGETS[relation]}
    kind = "view" if relation.startswith("v_") else "table"
    message = await refusal(db, reader, writes[command].format(relation), params)
    # Exact, so that a row-level security refusal does not pass for a missing grant.
    assert message == f"permission denied for {kind} {relation}"
    assert_seed_is_intact(seeded)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("reader", "target"),
    [
        (reader, target)
        for reader in READER_TIERS
        for target in (*ROLES, "postgres")
        if target != f"{reader}_reader"
    ],
)
async def test_reader_cannot_set_role(
    seeded: Disposable, db: Database, reader: str, target: str
) -> None:
    message = await refusal(db, reader, f"SET ROLE {target}")
    assert message == f'permission denied to set role "{target}"'
    assert_seed_is_intact(seeded)
