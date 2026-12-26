# Ticket M0.2 — FastAPI App, Signed Demo JWTs, Thread Binding & GitHub Actions CI

## Objective
Stand up the FastAPI application skeleton with `/api/v1/health`, backend-signed short-lived demo JWTs, database-enforced `conversation_threads` ownership (closing the M0.1 judge finding), role-mapped DB dependencies, and a GitHub Actions CI pipeline running `ruff`, `pip-audit`, and the full Postgres test suite.

## Scope (Strictly Bounded)
1. **Dependencies (`pyproject.toml` + `uv.lock`):**
   - Runtime: add `PyJWT` (HS256 signing; do NOT use unmaintained `python-jose`).
   - Dev: add `httpx` (for FastAPI async/test client).
   - Keep `uv run pip-audit` 100% green.
2. **Alembic Migration `0002` (`migrations/versions/0002_session_thread_binding.py`):**
   - Add `UNIQUE (session_id, user_id, role)` on `demo_sessions`.
   - Replace the single-column FK on `conversation_threads(session_id)` with a composite FK:
     `FOREIGN KEY (session_id, user_id, role) REFERENCES demo_sessions (session_id, user_id, role)`
     so a thread's `user_id` and `role` can never diverge from its parent session.
   - Enable `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on `demo_sessions` and `conversation_threads`.
   - Grant `SELECT, INSERT` on `demo_sessions` and `conversation_threads` ONLY to `checkpoint_writer` (zero grants to `analyst_reader`, `commander_reader`, or `ingestion_writer`).
   - RLS policies for `checkpoint_writer` on both tables:
     `USING (session_id::text = current_setting('app.session_id', true))` and
     `WITH CHECK (session_id::text = current_setting('app.session_id', true))`.
3. **Auth & JWT Module (`src/vulnorrery/core/auth.py` + `config.py`):**
   - Require `JWT_SECRET_KEY` from env (minimum 32 characters; fail closed on startup if missing or too short; never log).
   - Add `JWT_TTL_MINUTES` (default `30`) to `.env.example` and `Settings`.
   - Sign short-lived HS256 JWTs with claims: `sub` (`user_id`), `sid` (`session_id`), `role` (`tier1_analyst` | `tier3_commander`), `iat`, `exp`, `jti`.
   - Verification enforces explicit `algorithms=["HS256"]` and rejects expired, tampered, unsigned (`alg: none`), or missing-claim tokens.
   - FastAPI auth dependency extracts `(session_id, user_id, role)` strictly from the verified JWT, checks inside a `checkpoint_writer` transaction (`set_config('app.session_id', sid, true)`) that the matching `demo_sessions` row exists and `expires_at > now()`, and ignores any client-supplied `role` header/body/query param.
   - FastAPI DB-role dependency maps verified `role` -> `analyst_reader` or `commander_reader` async session automatically.
4. **FastAPI App & Endpoints (`src/vulnorrery/api/`):**
   - `src/vulnorrery/main.py`: FastAPI app with lifespan managing engine shutdown cleanly.
   - `GET /api/v1/health`: runs `SELECT 1` via `analyst_reader`; returns `200 {"status": "ok", "database": "ok"}` or `503` without leaking credentials/stack traces.
   - `POST /api/v1/auth/demo-token`: accepts `{"persona": "tier1_analyst" | "tier3_commander"}` (strict Pydantic Literal), derives `user_id` server-side (`demo-tier1-analyst` / `demo-tier3-commander`), generates a new `session_id` UUID, writes `demo_sessions` inside `checkpoint_writer` scoped to that `session_id`, and returns `{access_token, token_type, expires_at, session_id, role}`.
   - `GET /api/v1/auth/me`: requires valid Bearer JWT; returns `{session_id, user_id, role, expires_at}`.
   - `POST /api/v1/threads`: creates a `conversation_threads` row bound to the authenticated session's `(session_id, user_id, role)`; returns `201 {thread_id, session_id, role, created_at}`.
   - `GET /api/v1/threads/{thread_id}`: returns the thread ONLY if owned by the caller's active `session_id`; returns `404` for nonexistent OR another session's/tier's thread (never leaks existence).
5. **GitHub Actions CI (`.github/workflows/ci.yml`):**
   - Trigger on `push` to `main` and `pull_request`.
   - Uses `uv sync --frozen`, runs `ruff check .` and `pip-audit`, boots Postgres via `docker compose up -d --wait` (using ephemeral CI test passwords in workflow env), runs `alembic upgrade head`, and runs full `pytest`.

## Acceptance Criteria (Must All Pass)
- [ ] `uv run alembic upgrade head` and downgrade/re-upgrade pass cleanly for migration `0002`.
- [ ] **Composite FK Enforcement:** DB rejects inserting a `conversation_threads` row whose `user_id` or `role` does not match its `demo_sessions` row.
- [ ] **JWT Security:** Tampered, expired, `alg: none`, and missing-token requests return `401`. Passing a forged `role` field/header on authenticated routes has zero effect.
- [ ] **Thread Isolation (Cross-Session & Cross-Tier):** Session A (`tier1_analyst`) cannot read Session B's (`tier3_commander` or another `tier1_analyst`) thread (`404`), enforced at both API and Postgres RLS layers.
- [ ] **Role-Mapped DB Session:** Authenticated `tier1_analyst` resolves to `analyst_reader` (`current_user == 'analyst_reader'`) and `tier3_commander` resolves to `commander_reader`.
- [ ] `/api/v1/health` returns `200` with DB up and fails cleanly without leaking secrets.
- [ ] GitHub Actions CI passes green on push/PR (`ruff`, `pip-audit`, and all M0.1 + M0.2 tests).