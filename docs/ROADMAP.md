# VulnOrrery — 12-Week Delivery Checklist

## Phase 1: Recruiter-Ready V0.5 (~85 hrs | Weeks 1–5)
- [ ] **Week 1 (M0 — Foundation, 5-Role RLS, Auth & CI)**
  - [ ] M0.1: `pyproject.toml` (`uv`), OrbStack `docker-compose.yml` (`pgvector:pg16`), Alembic, 5 Postgres roles, `FORCE RLS`, `security_invoker` views, concurrent RLS pytest suite
  - [ ] M0.2: FastAPI app skeleton, `/api/v1/health`, signed demo JWTs (`/api/v1/auth/demo-token`), `conversation_threads` binding, GitHub Actions CI (`ruff` + `pytest` + `pip-audit`)
- [ ] **Week 2 (M1 — Authoritative Data & Synthetic Enterprise)**
  - [ ] Ingest CISA KEV + ~300 non-KEV CVEs + CISA Vulnrichment (`automatable`, `technical_impact`) + timestamped FIRST EPSS
  - [ ] Generate versioned synthetic enterprise (200 assets, 6 depts, 12 services, ~1,500 findings, `remediation_actions`, 15 Tier-3 reports, 25 advisories) + `voyage-4-lite` embeddings
- [ ] **Week 3 (M2 — BOD 26-04 Engine, Typed Retrieval & 500+ RLS Tests)**
  - [ ] Deterministic BOD 26-04 engine (all 16 combinations → `3DF`, `3D`, `14D`, `60D`, `FSU`) + `enterprise_priority` (`P0–P3`)
  - [ ] Parameterized SQLAlchemy tools + Postgres hybrid search (`pgvector` + `ts_rank_cd` RRF)
  - [ ] 500+ automated RLS regression tests (including concurrent pooled connections) + 40-question baseline eval
- [ ] **Week 4 (M3 — LangGraph Core, Citations & Dual-Tier Poison Test)**
  - [ ] LangGraph core (`langgraph-checkpoint>=4.4.1`, allowlisted state classes), grounded citations, remote-image/link blocker, provenance validator, partial/safe refusal
  - [ ] Test 1 poisoned advisory across both Tier-1 and Tier-3 sessions proving containment
- [ ] **Week 5 (M4 — V0.5 Launch Gate → Resume Ready)**
  - [ ] Minimal 1-page React Interactive Replay UI (posture summary, priority queue, persona toggle, evidence drawer)
  - [ ] Deploy API (Neon + Render + daily spend cap) & UI (Vercel), publish baseline benchmarks + 90-second video

## Phase 2: GraphRAG, Simulator, PromptShield & Full Evals (Weeks 6–9)
- [ ] **Week 6 (M5 — Neo4j GraphRAG & CTID Reconciliation):** Public Neo4j (ATT&CK v20.2 `T1698` + CTID v16.1 coverage table), parameterized Cypher tools, 48h GitHub Action sync, GraphRAG vs SQL ablation
- [ ] **Week 7 (M6 — Corrective RAG, Guardrails & Observability):** CRAG grader + max-2 rewrite loop, swappable Groq Prompt Guard 2, Langfuse Cloud (redacted traces), optional `rerank-3-lite` ablation
- [ ] **Week 8 (M7 — Action-Based OR-Tools Simulator):** Constrained optimization over `remediation_actions` (`OPTIMAL` vs `FEASIBLE`), Markdown/CSV briefing exports, precomputed Replay scenarios
- [ ] **Week 9 (M8 — PromptShield ONNX & PDF Domain-Shift Study):** Isolated offline PDF worker (MarkItDown `convert_stream`, hidden-text scanner, `pypdfium2`), PromptShield ONNX FP32/INT8 benchmark on 25 poisoned + 25 benign PDFs

## Phase 3: Full Benchmarks, Flagship UI & Polish (Weeks 10–12)
- [ ] **Week 10 (M9 — Full 200-Case Held-Out Evaluation Suite):** Complete retrieval ablation, DeepSeek/Gemini cost-latency matrix, Tier-1 & Tier-3 adaptive red-team report (`EVALUATION.md`)
- [ ] **Week 11 (M10 — Flagship Standalone React App):** Posture Overview, Copilot + CLI drawer + LangGraph trace viewer, What-If Simulator UI, Security Lab, opt-in Live Mode
- [ ] **Week 12 (M11 — Launch & Optional MCP Server):** Read-only `fastmcp` server, link from personal React portfolio, final `THREAT_MODEL.md` & walkthrough video