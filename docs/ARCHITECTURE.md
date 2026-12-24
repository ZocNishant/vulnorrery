# VulnOrrery — System Architecture (V2.1 Locked)

## Core Engineering Thesis
Can an AI system deliver evidence-backed vulnerability prioritization and remediation plans while holding its authorization and decision boundaries even when its prompt-injection detector fails?

## Core Principles
1. **Deterministic Decisions, Grounded Explanations:** Python computes vulnerability priority (CISA BOD 26-04 SSVC + FIRST EPSS) and constrained remediation optimization (Google OR-Tools). LLMs plan parameterized tool calls and synthesize cited explanations. Retrieved document text must NEVER supply inputs to decision or optimization functions.
2. **Defense-in-Depth Under Adaptive Attack:** Assume document-level prompt-injection detection (PromptShield / text filters) will occasionally fail. Authorization, output policy, and tool boundaries must still hold in both Tier-1 and Tier-3 sessions.
3. **Engine Parity (Local → $0 Cloud):** Local dev uses OrbStack + Docker Compose (`pgvector/pgvector:pg16`, later `neo4j:5-community`). Production swaps only `.env` credentials (Neon Free, Neo4j AuraDB Free, Render Free, Vercel Hobby, Langfuse Cloud Hobby).

## Authoritative Data Stores & Security Boundaries

### 1. PostgreSQL 16 + `pgvector` (Single Authoritative Enterprise Store)
- Stores all enterprise assets, services, CVEs (KEV + non-KEV + CISA Vulnrichment + timestamped FIRST EPSS), `asset_vulnerabilities`, `remediation_actions`, `action_findings`, `document_chunks` (`vector(1024)` HNSW + `tsvector` GIN using `ts_rank_cd` + RRF), `quarantined_documents`, `demo_sessions`, `conversation_threads`, and LangGraph `checkpoints*`.
- **5 Least-Privilege Database Roles:**
  1. `migration_owner`: Runs Alembic DDL migrations only. Never used by the web app.
  2. `analyst_reader`: Tier-1 runtime read role (`clearance_level IN ('public', 'tier1_analyst')`).
  3. `commander_reader`: Tier-3 runtime read role (`clearance_level IN ('public', 'tier1_analyst', 'tier3_commander')`).
  4. `ingestion_writer`: Writes ingested feeds, chunks, and quarantine records.
  5. `checkpoint_writer`: Reads/writes LangGraph checkpoint tables scoped by transaction session context.
- **Hard RLS Rules:**
  - `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on `asset_vulnerabilities`, `document_chunks`, and LangGraph checkpoint tables.
  - Derive clearance from PostgreSQL `current_user` (separate DB logins per role)—NEVER use `SET LOCAL app.current_role`.
  - Pass session/thread scope via `SELECT set_config('app.session_id', $1, true)` inside an explicit transaction (pool-safe under async SQLAlchemy).
  - All views MUST declare `WITH (security_invoker = true)`.

### 2. Neo4j 5 Community / AuraDB Free (Public Threat Intelligence Only — Phase 2)
- Contains **zero** restricted enterprise data (Neo4j Community has no native RBAC).
- Stores MITRE ATT&CK v20.2 (including `T1698` Indirect Prompt Injection) + version-reconciled MITRE CTID CVE/KEV mappings with explicit `provenance` (`observed` vs `ctid_mapped`).
- Accessed via parameterized read-only Cypher templates with graceful fallback to PostgreSQL if unavailable.

## Orchestration & Output Controls
- **Single Framework:** LangGraph with `langgraph-checkpoint >= 4.4.1` (prefer `4.4.2`) and `langgraph-checkpoint-postgres >= 3.3.0`.
- **Serialization:** Strict MessagePack with an explicit allowlist of VulnOrrery Pydantic state classes.
- **Auth & Threads:** Backend-signed short-lived demo JWTs (`POST /api/v1/auth/demo-token`). Frontend never sends a raw `role` field. `conversation_threads` binds `thread_id -> (session_id, user_id, role)`.
- **Tools:** Predefined, typed Pydantic tools only (no free-form NL2SQL / NL2Cypher in V1).
- **Tier-3 & Output Guardrails:** Block all remote Markdown images, enforce strict URL allowlist on links, enforce hard provenance checks (technique-overlap paths cannot assert confirmed APT exploitation), and validate output before releasing sensitive text.
- **Model Gateway:** In-process **LiteLLM Python SDK** (not proxy server). Embeddings: Voyage `voyage-4-lite`; Light dev: Gemini Flash; Bulk evals/live: DeepSeek V4.1 Flash with hard daily spend cap; Input guard: swappable Groq Llama Prompt Guard 2 interface.

## Ingestion & PromptShield (Unified Flagship)
- Offline/isolated worker (no network): Microsoft MarkItDown (`convert_stream`, `enable_plugins=False`), deterministic PDF hidden-text inspection (font size, color, render mode `Tr 3`), `pypdfium2` page rendering, and `VisualInjectionDetector` interface.
- PromptShield (ResNet-50) plugs in during Phase 2 as ONNX (FP32/INT8) with an explicit web-screenshot-to-PDF domain-shift evaluation. Heavy ONNX inference never runs inside Render's 512 MB API process.

## Frontend & Hosting Mitigation
- Standalone React + TypeScript app on Vercel linked from personal portfolio.
- Defaults to **Interactive Replay Mode** (instant verified snapshots, zero cold-start friction) with opt-in **Live Mode** against Render Free.