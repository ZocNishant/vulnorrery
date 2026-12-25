# Ticket M0.1 — Local Postgres Infrastructure, 5-Role Auth Model & Forced RLS

## Objective
Boot a reproducible PostgreSQL 16 + `pgvector` environment via OrbStack Docker Compose, configure `uv` dependencies and Alembic, create the 5 least-privilege database roles and initial schema with `FORCE ROW LEVEL SECURITY` and `SECURITY INVOKER` views, and prove isolation under concurrent async SQLAlchemy connections.

## Scope (Strictly Bounded)
1. **Dependencies (`pyproject.toml` + `uv.lock`):**
   - Runtime: `fastapi`, `uvicorn[standard]`, `sqlalchemy[asyncio]`, `asyncpg`, `psycopg[binary]`, `alembic`, `pgvector`, `pydantic`, `pydantic-settings`.
   - `python-dotenv` added 2026-12-25 as a direct dependency (it was already locked through `pydantic-settings`): `core/config.py` calls it to read `.env` without `${...}` interpolation.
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

## Decisions, Limits & Deferrals

**User-approved additions (ST2):**
- `ingestion_writer` gets SELECT/INSERT/UPDATE policies on `asset_vulnerabilities` and `document_chunks`.
- `document_chunks.clearance_level` has the same CHECK as `asset_vulnerabilities`.
- The quarantine table and its grants are deferred.
- No runtime grants on `demo_sessions` or `conversation_threads` until M0.2.
- EXECUTE on the large-object functions (`lo_*`, `loread`, `lowrite`) is revoked from PUBLIC. This is local-superuser hardening. Without superuser rights the revoke has no effect, so readers could write large objects there, and `init-roles.sh` as written needs a superuser. This is expected behaviour, not tested on Neon; include it in the M4 reassessment.

**Accepted residual:** any login role can change its own password and store ordinary settings on itself, and Postgres cannot revoke this. An attacker able to run arbitrary SQL as a role could therefore set a known password and log in directly, bypassing application controls. Loopback-only publishing limits the direct login locally. Changing the password also locks the application out until an administrator resets it. Reassess both before the M4 Neon deployment. Role-level timeouts are defaults, not security boundaries.

**Limit:** transaction-local `app.session_id` protects against pooling mistakes, not against arbitrary SQL as `checkpoint_writer`, which can choose any session ID.

**For ST3:**
- Set `app.session_id` to `''` explicitly on connect and on check-in, and commit. Do not use `RESET`: it restores the connection default, which could be a superuser-stored value.
- Test with such a stored default present and no startup parameter. Pytest covers this with an injected connection default; the real superuser-stored default (`ALTER ROLE ... SET`) is checked live in a throwaway Compose project, because it needs the superuser and commits a role change.
  - Steps: start a separate project (own name, port and dummy passwords) and run `alembic upgrade head`; commit a stub row as session A; as superuser run `ALTER ROLE checkpoint_writer SET app.session_id = '<A>'`; read the stub over a plain `checkpoint_writer` connection, then through `Database(pool_size=1, max_overflow=0)`; remove the project with `down -v`.
  - Result (2026-12-25, Docker Desktop): the plain connection saw A's row. `Database` saw no rows when unscoped (fresh, reused, after an exception) or scoped to B, and saw A's row only when scoped to A.
- Do not rely on session-level cleanup behind a transaction-mode pooler.

**For M0.2:** `conversation_threads` must agree with `demo_sessions` on user and role before any runtime grant.

**Deferred:** image digest pinning, password strength, timeouts, connection limits, and stale pooled connections after a database restart (`pool_pre_ping` is off). Before the M4 Neon deployment, also require TLS for runtime connections: asyncpg's default `sslmode=prefer` can fall back to plaintext.

## Acceptance Criteria (Must All Pass)
- [x] `docker compose up -d` starts healthy Postgres 16 + `pgvector` on Docker Desktop. (Reworded from OrbStack, approved 2026-12-25; OrbStack is untested.)
- [x] `uv run alembic upgrade head` applies cleanly as `migration_owner`.
- [x] **Test 1 (Role Isolation):** `analyst_reader` sees `public` + `tier1_analyst` rows and 0 `tier3_commander` rows across both tables AND `v_open_findings` (`security_invoker`).
- [x] **Test 2 (Commander Access):** `commander_reader` sees all 3 clearance tiers.
- [x] **Test 3 (Write Blocking):** `analyst_reader` and `commander_reader` receive `InsufficientPrivilegeError` on `INSERT`, `UPDATE`, `DELETE`, and `SET ROLE`.
- [x] **Test 4 (Concurrent Pool Isolation):** 20 concurrent async tasks running interleaved `analyst_reader`, `commander_reader`, and `checkpoint_writer` sessions (with different `session_id`s via `set_config(..., true)`) observe **zero cross-session or cross-tier leaks**.
- [x] `uv run ruff check .` and `uv run pytest` exit 0.