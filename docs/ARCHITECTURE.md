# Architecture

CausalGate is a modular monolith: one FastAPI process with logically separated planes, one database per environment (live, and an optional isolated demo workspace), and in-process MCP upstreams for the demo connectors. That gives the smallest deployable unit that still shows every control. Planes talk through the `Container` (`src/causalgate/container.py`), never through globals, so each can be tested in isolation and split out later. See ADR-001.

## Component map

| Package | Plane | Responsibility |
|---|---|---|
| `gateway/` | A | `providers.py` (mock, Ollama, OpenAI-compatible), `router.py` (complexity scoring, default routing registry), `resilience.py` (circuit breakers, exact/semantic/Redis caches), `service.py` (virtual keys, atomic budget reservation, fallback loop, cost attribution, batched usage writes) |
| `mcp_gate/` | B | `fingerprint.py` (canonical SHA-256), `decoding.py` (normalization + bounded recursive decoding), `detectors.py` (SSRF, path, shell, secrets, prompt injection, tool poisoning), `policy.py` (default Green/Amber/Red policy), `engine.py` (7-stage cascade + response scanning), `registry.py` (pinning, drift, quarantine), `upstream.py` (official SDK `Client`), `proxy.py` (CausalGate MCP server), `demo_servers.py` |
| `agent/` | C | `trajectory.py` (plan DAG, prerequisites, argument binding, loop detection), `approvals.py` (independent single-use approvals), `executor.py` (the single secure tool-execution path; live or cassette backend) |
| `rag/` | C | `embeddings.py` (hashing embedder, optional FastEmbed), `service.py` (ingestion, versioning, ACL-in-SQL BM25 + dense + RRF, confidence, extractive grounded answers, citation verification) |
| `governance/` | D | `registry.py` (versioned registries and per-environment deployments), `proposals.py` (two-person approval, golden evaluation, promotion), `audit.py` (HMAC chain, Ed25519 checkpoints, verification) |
| `recorder/` | D | `traces.py` (runs, steps, cassettes with keyed input hashes), `replay.py` (offline replay, comparison, step re-evaluation, Markdown reports) |
| `resolveops/` | E | `connectors/` (contract + SQLite), `mock_jira.py` (Jira-shaped REST API + HTTP connector), `mcp_server.py` (the 4 tools as an SDK `MCPServer`), `workflow.py` (LangGraph graph + resume) |
| `environments.py` | – | Demo/Live planes (`EnvironmentManager`), credential-based routing, `simulation_settings()`, sandbox factory (template clone), egress guard, isolation attestation, per-environment MCP dispatch |
| `scenarios/` | – | Interactive Scenario Demonstration Engine: versioned definition schema and registry, 18 registered handlers, execution service (lifecycle, controls, approvals, watchdog), persisted event bus + SSE, comparison/verdict/fix explanation, evidence bundles, replay, benchmark-run harness. See [SCENARIO_ENGINE.md](SCENARIO_ENGINE.md) |
| `attacklab/` | – | 51 executable scenarios against live components |
| `bench/` | – | dataset generator, 4 baselines, runner, reports |
| `api/` | – | HTTP routers; every endpoint checks permissions server-side |
| `security/` | – | canonical JSON, PII/secret redaction, key loading |
| `ratelimit.py` | – | per-client token buckets (nginx edge zones), address normalization, open-stream cap; on by default for public demos |
| `preflight.py` | – | `causalgate preflight --profile ...`: judges a configuration against a deployment profile without starting anything |
| `observability/` | – | metrics, Prometheus text, batched event writer |

## Request flows

### 1. Agent tool call (ResolveOps or an external MCP client)

```mermaid
sequenceDiagram
  participant Agent
  participant Exec as SecureToolExecutor
  participant Reg as McpRegistry
  participant Eng as SecurityEngine
  participant Traj as TrajectoryState
  participant Up as MCP upstream (SDK Client)
  participant Rec as Recorder / Audit
  Agent->>Exec: call(tool, args, run_id)
  Exec->>Reg: ensure_fresh(server) (list_tools ≤ every 5 s, drift → quarantine)
  Exec->>Eng: evaluate(ctx + trajectory)
  Eng->>Eng: integrity → authz → run limits → schema(pinned) → decode+detect → trajectory → autonomy
  alt BLOCK
    Exec->>Rec: step(BLOCK, reasons) + security event
  else REQUIRE_APPROVAL
    Exec->>Rec: approval request (single use, bound to args hash + run)
  else ALLOW (or approved)
    Exec->>Up: tools/call (2026-07-28 stateless envelope)
    Up-->>Exec: result
    Exec->>Eng: scan_response (sanitize injection, redact PII/secrets)
    Exec->>Traj: record(result) (progress, prerequisites, refund totals)
    Exec->>Rec: step + redacted cassette + event
  end
```

The MCP gateway (`/mcp/`) is the same path exposed to external clients. Its tools are named `<server>__<tool>`, and it lists **pinned** definitions only, so a mutated upstream description never reaches a client's model.

### 2. RAG query

`principal → SQL ACL predicate (clearance, department, allowed roles, status='active')` is applied **inside** the FTS5 query and the dense-vector candidate query. Then: RRF (k = 60) → drop chunks whose ingestion-time injection score ≥ policy threshold → confidence (60% lexical coverage + 40% dense similarity) → extractive answer with `[S#]` markers → citation verification (markers must exist and each cited sentence must overlap its source ≥ 50%) → `ANSWERED` or `INSUFFICIENT_EVIDENCE`.

### 3. LLM request

Virtual key (SHA-256 lookup, 30 s process cache) → model validation → atomic budget reservation (`UPDATE … WHERE requests_used < budget`) → cache decision (bypass on PII, on non-zero temperature, or on request; key = team + model + messages + params) → candidates (`auto` → complexity tier; explicit → model + fallbacks) → circuit breaker → retries with `Retry-After`-aware backoff → cost from the routing registry → batched usage write.

### 4. Change management

Proposal (author) → two distinct approvers, author excluded → golden evaluation (security invariants for tool policies, servability for routing, golden RAG questions for prompts) → promotion creates a new registry version and deploys it to one environment. Every step is audited.

### 5. Replay

Original run → its tool cassettes (redacted responses keyed by an HMAC of the raw arguments) and recorded LLM outputs → the same workflow re-runs with a `CassetteBackend` (no live tools, no approval requests, never resumable), optionally under a different policy or prompt version and with the original `as_of` time → step-aligned comparison with explanations derived from reason codes and the policy diff.

### 6. Scenario execution (Demo and Live)

```mermaid
sequenceDiagram
  participant UI as Scenario Center
  participant API as /api/scenarios
  participant Svc as ScenarioService (plane of the credential)
  participant SB as SandboxFactory
  participant Bus as EventBus (scenario_events)
  UI->>API: POST /{id}/execute (session token → plane)
  API->>Svc: authorize (role, environment, live rules) → validate definition snapshot
  Svc->>SB: clone baseline sandbox (+ protected sandbox in Demo)
  Svc->>Bus: VALIDATING → INITIALIZING → attestation
  Svc->>Svc: baseline lane in sandbox (egress guard on)
  Svc->>Svc: protected lane: real CausalGate services (sandbox in Demo, live plane read-only in Live)
  Svc->>Bus: steps, interventions, approvals, results, COMPARISON, COMPLETED
  UI-->>API: GET /{exec}/stream (SSE, resume with Last-Event-ID)
  API-->>UI: persisted events in seq order
```

Planes are separate `Container`s with their own database, keys, MCP servers and scenario service. The credential decides the plane; a disabled plane refuses its credentials. Scenario sandboxes are third-class containers (environment `sandbox`) that are never reachable through the API.

## Assurance loop (1.4.0)

`AssuranceService` (`assurance/service.py`) wraps the agent executor's decision: autonomy overlay before human
approval, then journal + receipt + budget charge after it. `TimeMachine` replays journal entries through a private
`SecurityEngine` with frozen inputs (`FrozenTrajectory`, recorded integrity status). `RedTeam` evaluates
development-split hijack cases exactly as GovernBench's CausalGate defence does and recorded decisions through the
Time Machine. Tables: `decision_journal`, `receipt_batches`, `autonomy_budgets` (migration 0005). The web app adds
five pages and a lazily loaded three.js view. See [ASSURANCE_LOOP.md](ASSURANCE_LOOP.md).

## Data model (main tables)

`users, teams, virtual_keys, usage_records` · `mcp_servers, tool_pins, drift_events, security_events` · `runs, run_steps, cassettes, approval_requests` · `documents, chunks (+ chunks_fts FTS5 / tsvector + chunk_vectors pgvector)` · `registry_versions, deployments, change_proposals, proposal_approvals, golden_eval_runs` · `audit_log (append-only triggers), audit_checkpoints` · `hd_* (SQLite helpdesk), jira_* (mock Jira store)` · `attack_lab_results` · `scenario_definitions, scenario_executions, scenario_events, scenario_favorites, benchmark_runs`.

Migrations: Alembic `0001` (autogenerated schema), `0002` (dialect-specific FTS5 / tsvector + pgvector and append-only triggers), `0003` (scenario engine) and `0004` (session revocation, OIDC login state, cross-process scenario controls). `causalgate init` runs them. All four are verified on SQLite and PostgreSQL 16 + pgvector. 1.3.2 adds no migration.

## Concurrency and performance design

- The security engine is pure in-memory CPU work. Policy and pins are cached and invalidated when deployed. Validators are compiled once per schema hash.
- Security events and gateway usage are written by background batch writers (100 ms / 256 items), so the hot path never waits on SQLite.
- Gateway budgets use one conditional `UPDATE`, which is race-free across processes.
- Auth dependencies are `async`, so a request does not hop through the thread pool for authentication. Together with the pure-ASGI middleware, key caching and batched writes, this took the saturated policy endpoint from 183 req/s (first load-test run) to 261 req/s (final run). The individual contribution of each change was not measured separately.
- SQLite runs in WAL mode with `busy_timeout`. Use PostgreSQL for more than one worker or replica (ADR-003).

## Request path through the middleware (outermost first)

`RateLimitMiddleware` (public demos: per-client buckets, open-stream cap, cheapest refusal) -> `BodyLimitMiddleware`
(413 above `CG_MAX_REQUEST_BYTES`) -> tracing (when `CG_OTEL_ENDPOINT` is set) -> `ObserveMiddleware` (metrics;
security headers on every response, HSTS when the deployment runs in production) -> CORS -> routers, each checking
permissions server-side.

## Deployment topologies

| Topology | Use |
|---|---|
| Single container + SQLite volume | demos, single-team pilots |
| Container + PostgreSQL/pgvector (`--profile postgres`) | multiple workers, larger corpora |
| + Redis (`CG_REDIS_URL`) | shared exact cache across replicas |
| + Ollama (`--profile ollama`) | real local models, LLM-judge baseline |
| GitHub Pages / Vercel static demo | read-only recorded snapshot (including recorded executions of all 19 scenarios); no backend, no secrets |
| Render free web service | public interactive demo from `render.yaml` (Docker, `PORT`, in-app limiter keyed on `CF-Connecting-IP`); ephemeral |
| Public interactive demo | demo workspace only (`CG_LIVE_ENVIRONMENT_ENABLED=false`); see DEPLOYMENT §0 |
