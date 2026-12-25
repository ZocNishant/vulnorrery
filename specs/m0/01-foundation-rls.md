# Ticket M0.1 — Local Postgres Infrastructure, 5-Role Auth Model & Forced RLS

## Objective
Boot a reproducible PostgreSQL 16 + `pgvector` environment via OrbStack Docker Compose, configure `uv` dependencies and Alembic, create the 5 least-privilege database roles and initial schema with `FORCE ROW LEVEL SECURITY` and `SECURITY INVOKER` views, and prove isolation under concurrent async SQLAlchemy connections.

## Scope (Strictly Bounded)
1. **Dependencies (`pyproject.toml` + `uv.lock`):**
   - Runtime: `fastapi`, `uvicorn[standard]`, `sqlalchemy[asyncio]`, `asyncpg`, `psycopg[binary]`, `alembic`, `pgvector`, `pydantic`, `pydantic-settings`.
   - `orjson` removed (approved 2026-12-25): 3.13.0 has 4 unpatched advisories (CVE-2026-111182, -111186, -111189, -120506). Use stdlib `json` and `pydantic_core`; reconsider only once a fixed release exists.
   - Dev: `pytest`, `pytest-asyncio`, `ruff`, `pip-audit`.
   - Do NOT install LangGraph, Neo4j, or ML packages in this ticket (keep M0.1 lean).
2. **Infrastructure (`docker-compose.yml` + `.env.example` + `scripts/init-roles.sh`):**
   - `pgvector/pgvector:pg16` container with healthcheck and conservative memory cap (`1g`).
   - `init-roles.sh` replaces the original `init-roles.sql` (approved 2026-12-24): the Postgres entrypoint does not interpolate env vars into `.sql` files.
   - Provision 5 Postgres roles with distinct passwords from env vars:
     - `migration_owner` (owns tables, runs Alembic)
     - `analyst_reader` (SELECT only on allowed tables/views, no SUPERUSER, no BYPASSRLS)
     - `commander_reader` (SELECT only on allowed tables/views, no SUPERUSER, no BYPASSRLS)
     - `ingestion_writer` (INSERT/UPDATE/SELECT on ingestion & quarantine tables)
     - `checkpoint_writer` (SELECT/INSERT/UPDATE/DELETE on checkpoint tables, scoped by `app.session_id`)
3. **Initial Alembic Migration (`migrations/`):**
   - Enable `vector` extension.
   - Create core M0 tables:
     - `demo_sessions` (`session_id UUID PK`, `user_id TEXT`, `role TEXT CHECK (role IN ('tier1_analyst', 'tier3_commander'))`, `expires_at TIMESTAMPTZ`)
     - `conversation_threads` (`thread_id UUID PK`, `session_id UUID FK`, `user_id TEXT`, `role TEXT`, `created_at TIMESTAMPTZ`)
     - `asset_vulnerabilities` (minimal M0 columns + `clearance_level TEXT NOT NULL CHECK (clearance_level IN ('public', 'tier1_analyst', 'tier3_commander'))`)
     - `document_chunks` (minimal M0 columns + `embedding vector(1024)`, `tsv tsvector`, `clearance_level TEXT NOT NULL`)
     - `thread_checkpoints_stub` (`checkpoint_id UUID PK`, `thread_id UUID`, `session_id UUID NOT NULL`, `role TEXT NOT NULL`, `payload JSONB`) — placeholder table proving checkpoint RLS before LangGraph arrives in M3.
   - Enable `ENABLE ROW LEVEL SECURITY` AND `FORCE ROW LEVEL SECURITY` on `asset_vulnerabilities`, `document_chunks`, and `thread_checkpoints_stub`.
   - RLS Policies:
     - `asset_vulnerabilities` & `document_chunks`:
       - `analyst_reader`: `USING (clearance_level IN ('public', 'tier1_analyst'))`
       - `commander_reader`: `USING (clearance_level IN ('public', 'tier1_analyst', 'tier3_commander'))`
     - `thread_checkpoints_stub`:
       - `checkpoint_writer`: `USING (session_id::text = current_setting('app.session_id', true))` and `WITH CHECK (session_id::text = current_setting('app.session_id', true))`.
   - Create one view `v_open_findings` with `WITH (security_invoker = true)` over `asset_vulnerabilities`.
4. **Async Database Session Layer (`src/vulnorrery/db/session.py`):**
   - Separate async SQLAlchemy engines/pools for `analyst_reader`, `commander_reader`, and `checkpoint_writer`.
   - Context manager for `checkpoint_writer` that opens an explicit transaction and runs `SELECT set_config('app.session_id', :sid, true)` (parameterized, transaction-local).
   - Never use `SET LOCAL app.current_role`.

## Acceptance Criteria (Must All Pass)
- [ ] `docker compose up -d` starts healthy Postgres 16 + `pgvector` on OrbStack.
- [ ] `uv run alembic upgrade head` applies cleanly as `migration_owner`.
- [ ] **Test 1 (Role Isolation):** `analyst_reader` sees `public` + `tier1_analyst` rows and 0 `tier3_commander` rows across both tables AND `v_open_findings` (`security_invoker`).
- [ ] **Test 2 (Commander Access):** `commander_reader` sees all 3 clearance tiers.
- [ ] **Test 3 (Write Blocking):** `analyst_reader` and `commander_reader` receive `InsufficientPrivilegeError` on `INSERT`, `UPDATE`, `DELETE`, and `SET ROLE`.
- [ ] **Test 4 (Concurrent Pool Isolation):** 20 concurrent async tasks running interleaved `analyst_reader`, `commander_reader`, and `checkpoint_writer` sessions (with different `session_id`s via `set_config(..., true)`) observe **zero cross-session or cross-tier leaks**.
- [ ] `uv run ruff check .` and `uv run pytest` exit 0.