"""Initial M0 schema, grants and forced row-level security.

Revision ID: 0001
Revises:
Create Date: 2026-12-25

Runs as migration_owner, which gets no policy: under FORCE it sees no rows.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLE_CHECK = "CHECK (role IN ('tier1_analyst', 'tier3_commander'))"
ALL_TIERS = "clearance_level IN ('public', 'tier1_analyst', 'tier3_commander')"
ANALYST_TIERS = "clearance_level IN ('public', 'tier1_analyst')"
OWN_SESSION = "session_id::text = current_setting('app.session_id', true)"
CLEARANCE_TABLES = ("asset_vulnerabilities", "document_chunks")
RLS_TABLES = (*CLEARANCE_TABLES, "thread_checkpoints_stub")


def upgrade() -> None:
    """Upgrade schema."""
    # A no-op here: the superuser created it, and migration_owner could not.
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")

    op.execute(f"""
        CREATE TABLE demo_sessions (
            session_id UUID PRIMARY KEY,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL {ROLE_CHECK},
            expires_at TIMESTAMPTZ NOT NULL
        )
    """)
    op.execute(f"""
        CREATE TABLE conversation_threads (
            thread_id UUID PRIMARY KEY,
            session_id UUID NOT NULL REFERENCES demo_sessions (session_id),
            user_id TEXT NOT NULL,
            role TEXT NOT NULL {ROLE_CHECK},
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """)
    op.execute(f"""
        CREATE TABLE asset_vulnerabilities (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            asset_id TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'remediated')),
            clearance_level TEXT NOT NULL CHECK ({ALL_TIERS})
        )
    """)
    op.execute(f"""
        CREATE TABLE document_chunks (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            document_id TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            content TEXT NOT NULL,
            embedding vector(1024),
            tsv tsvector
                GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
            clearance_level TEXT NOT NULL CHECK ({ALL_TIERS})
        )
    """)
    # Placeholder that proves checkpoint RLS until LangGraph's tables arrive (M3).
    op.execute(f"""
        CREATE TABLE thread_checkpoints_stub (
            checkpoint_id UUID PRIMARY KEY,
            thread_id UUID NOT NULL,
            session_id UUID NOT NULL,
            role TEXT NOT NULL {ROLE_CHECK},
            payload JSONB NOT NULL
        )
    """)
    op.execute("""
        CREATE VIEW v_open_findings WITH (security_invoker = true) AS
        SELECT id, asset_id, cve_id, status, clearance_level
        FROM asset_vulnerabilities
        WHERE status = 'open'
    """)

    for table in RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")

    for table in CLEARANCE_TABLES:
        op.execute(f"""
            CREATE POLICY {table}_analyst_select ON {table}
            FOR SELECT TO analyst_reader USING ({ANALYST_TIERS})
        """)
        op.execute(f"""
            CREATE POLICY {table}_commander_select ON {table}
            FOR SELECT TO commander_reader USING ({ALL_TIERS})
        """)
        op.execute(f"""
            CREATE POLICY {table}_ingestion_select ON {table}
            FOR SELECT TO ingestion_writer USING ({ALL_TIERS})
        """)
        op.execute(f"""
            CREATE POLICY {table}_ingestion_insert ON {table}
            FOR INSERT TO ingestion_writer WITH CHECK ({ALL_TIERS})
        """)
        op.execute(f"""
            CREATE POLICY {table}_ingestion_update ON {table}
            FOR UPDATE TO ingestion_writer
            USING ({ALL_TIERS}) WITH CHECK ({ALL_TIERS})
        """)
    op.execute(f"""
        CREATE POLICY thread_checkpoints_stub_checkpoint_session
        ON thread_checkpoints_stub FOR ALL TO checkpoint_writer
        USING ({OWN_SESSION}) WITH CHECK ({OWN_SESSION})
    """)

    # No runtime grants on demo_sessions or conversation_threads until M0.2.
    op.execute("""
        GRANT SELECT ON asset_vulnerabilities, document_chunks, v_open_findings
        TO analyst_reader, commander_reader
    """)
    op.execute("""
        GRANT SELECT, INSERT, UPDATE ON asset_vulnerabilities, document_chunks
        TO ingestion_writer
    """)
    op.execute("""
        GRANT SELECT, INSERT, UPDATE, DELETE ON thread_checkpoints_stub
        TO checkpoint_writer
    """)


def downgrade() -> None:
    """Downgrade schema. The vector extension stays: the superuser owns it."""
    op.execute("DROP VIEW v_open_findings")
    op.execute("DROP TABLE thread_checkpoints_stub")
    op.execute("DROP TABLE document_chunks")
    op.execute("DROP TABLE asset_vulnerabilities")
    op.execute("DROP TABLE conversation_threads")
    op.execute("DROP TABLE demo_sessions")
