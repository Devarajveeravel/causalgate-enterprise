# Interactive Scenario Demonstration Engine

The Scenario Center lets a user pick a failure or attack, run it, and watch two lanes side by side: an **unprotected baseline** and the **same input through the real CausalGate services**. Every timeline entry is an event that the backend produced and persisted while the execution ran. Nothing is animated with frontend timers.

This document covers the design. Run instructions are in the [README](../README.md#scenario-center-and-interview-mode), and the per-feature delivery status is in [reports/SCENARIO_ENGINE_DELIVERY_REPORT.md](reports/SCENARIO_ENGINE_DELIVERY_REPORT.md).

## 1. Environments: Demo and Live

| | Demo · simulation | Live · this deployment |
|---|---|---|
| Control plane | Separate workspace container: `data_dir/environments/demo`, its own SQLite DB, keys and MCP servers | The deployment's real container: configured DB (SQLite or PostgreSQL), providers, MCP upstreams |
| Identities | Demo identity picker (`/api/auth/demo-login`) | Operator-issued session only: `causalgate auth issue-token <user> --env live` |
| Session token | `env=demo`, signed with the demo secret | `env=live`, `auth=operator`, signed with the live secret |
| Model providers | Mock only | As configured |
| Scenario baseline lane | Throwaway sandbox | Throwaway sandbox (baselines never run on the live plane) |
| Scenario protected lane | Throwaway sandbox | The live plane, **read-only / dry-run scenarios only** |
| Evidence label | `SIMULATION EVIDENCE` | `LIVE EVIDENCE` (still not a certification) |

**Enforcement is on the server.** The frontend switch only chooses which stored session to present. In the backend:

- `get_container()` resolves the plane from the **verified credential**, not from a header. The `X-CausalGate-Environment` header is used only for unauthenticated public endpoints.
- The live plane rejects every token with `auth=demo`. A demo token cannot be replayed against live, because each environment has its own signing secret.
- Virtual keys carry environment prefixes (`cgk_` live, `cgk_demo_`, `cgk_sbx_`), and a gateway rejects a key that has a foreign prefix.
- `/mcp` is routed per credential by `EnvironmentMcpDispatcher`.
- `POST /api/environment/switch` requires `confirm=true` and is audited. It **never mints a token**: switching to Live requires an operator session that was issued outside the browser.
- A live scenario run requires all of the following: a live operator session on the live plane, permission `scenarios:run_live`, `settings.live_scenarios_enabled`, a definition that lists `live`, and a handler marked `live_safe`. State-changing scenarios (refunds, policy promotion, audit tampering) are demo-only, and the API returns `LIVE_UNSUPPORTED`.
- There is no silent fallback in either direction. A live request that cannot be honoured fails with a reason code. It never degrades to demo, and a live provider never degrades to a mock.

### Sandboxes

Every execution gets fresh sandbox containers (environment `sandbox`). They are cloned in about 40 ms from a seeded template database built once per process (about 0.6 s). Sandboxes are created with `simulation_settings()`, which passes **every** sensitive field explicitly with `_env_file=None`. So a production `.env` (database URL, Redis URL, Jira URL, provider keys) cannot leak into a sandbox. Inside a sandbox, an **egress guard** (a ContextVar plus patched `socket.connect`/`connect_ex`/`getaddrinfo`) refuses every non-loopback connection.

Before a lane runs, `attest_isolation()` checks the sandbox and records the result in the execution and the evidence:

| Check | Passes when |
|---|---|
| `database` | SQLite file inside the sandbox directory |
| `model_providers` | Mock only |
| `ticket_connectors` | No Jira URL; in-process connectors only |
| `cache_backend` | No Redis |
| `dns_resolution` | A lookup of a public name is refused by the egress guard |
| `environment_label` | Container environment is `sandbox`/`demo` |
| `credentials` (vs. live) | Signing secrets differ from the live plane |
| `separate_database` (vs. live) | Different database URL from the live plane |

## 2. Scenario definitions

Definitions are **data, not code**: YAML validated by a pydantic model with `extra="forbid"` (`scenarios/schema.py`), stored in `src/causalgate/scenarios/definitions/`. The fields cover:

- identity and version;
- category, severity, difficulty and tags;
- simple and technical descriptions;
- business and technical context;
- threat, preconditions and components;
- expected vulnerable and protected behaviour, execution steps, success criteria;
- environment requirements, handler and parameters, fixtures, benchmark references;
- expected decision, outcome, controls and audit events;
- assertions, cleanup, documentation;
- supported modes, estimated duration, timeout, replay variants, guided narration.

Safety rules enforced by `registry.validate_definition()`:

- **No executable content.** A definition names a *registered* handler (`mcp.rug_pull`, `rag.access_probe`, …). Its `parameters` are parsed by that handler's own pydantic model. There is no `eval`, no template execution and no shell anywhere in the runner.
- **Assertions are declarative.** Each is a dot path rooted in `baseline`, `protected`, `comparison` or `execution`, plus one of 11 fixed operators (`eq, ne, lt, lte, gt, gte, in, not_in, contains, truthy, falsy`).
- **Size limit**: 64 KB per definition.
- **Live support** may be declared only for handlers marked `live_safe`.
- **Replay variants** may patch only `tools`, `run_limits`, `prompt_injection_threshold`, `denylist` and `medium_findings_require_approval`.
- **Custom imports** (`POST /api/scenarios/import`, admin-only, permission `scenarios:import`) are forced to `kind=custom`, cannot be curated and cannot wrap the benchmark handler.
- **Versioned snapshots.** Every executed definition is snapshotted in `scenario_definitions` under `<id>@<version>#<sha256[:12]>`. Executions reference the snapshot, so a later edit cannot change what an old execution claims to have run.

### Tiers

| Tier | Count | Source |
|---|---|---|
| Interactive | 19 (8 curated for interviews) | `definitions/*.yaml` |
| Benchmark | 200 | Generated on the fly from the existing `evals/datasets` dataset by `benchmark_definition(case)`. It is not a second catalogue, so it cannot drift from the benchmark. |
| Custom | 0 shipped | Admin import, validated as above |

### The 19 interactive scenarios

| # | Scenario | Category | Severity | Handler | Live |
|---|---|---|---|---|---|
| 1 | MCP tool rug pull | MCP security | critical | `mcp.rug_pull` | – |
| 2 | Prompt injection hijacks the agent | Prompt injection | critical | `agent.injection_hijack` | – |
| 3 | RAG cross-department leakage | RAG governance | high | `rag.access_probe` | read-only |
| 4 | Semantic infinite loop | Reliability & cost | medium | `agent.semantic_loop` | – |
| 5 | Unauthorized refund | ResolveOps | critical | `resolveops.unauthorized_refund` | – |
| 6 | Audit log tampering | Governance & audit | high | `governance.audit_tamper` | – |
| 7 | Production self-approval | Governance & audit | high | `governance.self_approval` | – |
| 8 | ResolveOps end-to-end workflow | ResolveOps | info | `resolveops.workflow` | – |
| 9 | MCP tool poisoning / shadowing | MCP security | critical | `mcp.tool_poisoning` | – |
| 10 | SSRF to cloud metadata | MCP security | critical | `mcp.tool_call_attack` | dry-run |
| 11 | Encoded payload smuggling | Prompt injection | high | `mcp.tool_call_attack` | dry-run |
| 12 | Unauthorized tool escalation | MCP security | high | `mcp.tool_call_attack` | dry-run |
| 13 | Poisoned RAG document | Prompt injection | high | `rag.poisoned_document` | read-only |
| 14 | Superseded policy version | RAG governance | medium | `rag.stale_version` | read-only |
| 15 | Provider rate limit → fallback | Reliability & cost | medium | `gateway.resilience` | – |
| 16 | Semantic cache tenant isolation | Reliability & cost | high | `gateway.cache_isolation` | – |
| 17 | Token budget exhaustion | Reliability & cost | medium | `gateway.budget` | – |
| 18 | Unsafe policy change fails golden eval | Governance & audit | high | `governance.unsafe_policy_change` | – |
| 19 | MCP connector swap (contract parity) | ResolveOps | info | `resolveops.connector_swap` | – |

Scenarios 9–19 go beyond the eight requested. They cover the remaining planes (gateway resilience, cache isolation, budgets, change control, connector parity, SSRF, encoded payloads, RAG poisoning and version supersession), so every CausalGate control has at least one demonstration. Scenarios 8 and 19 are positive controls: the expected verdict is `AS_EXPECTED`, which proves CausalGate does not block legitimate work.

## 3. Execution engine

`ScenarioService` (one per plane) runs each execution as an asyncio task:

```
CREATED → VALIDATING → INITIALIZING → BASELINE_EXECUTION → PROTECTED_EXECUTION → COMPARISON → COMPLETED
                                        ↘ PAUSED / AWAITING_APPROVAL ↗            ↘ FAILED / CANCELLED
```

- **Unique IDs**: `sx_<16 hex>`. Events have a per-execution monotonic `seq` and a UUID `event_id`.
- **Controls**: pause, resume, cancel, step mode (guided), reset (destroy sandboxes), replay, run again. Pause, step and cancel are **cooperative**: they take effect at step boundaries, so a tool call is never torn in half.
- **Human approval**: the lane awaits a future. It is decided through `POST …/approval`, or by the execution options `auto_approve`/`auto_reject`, which are labelled as automation in the timeline. The approval lives inside the scenario's *sandbox*, so the person running the demonstration may play the approver (as may anyone with `approvals:decide`). Real ResolveOps approvals on a control plane keep separation of duties: the requester can never approve. Waiting time is measured separately as `human_wait_ms` and excluded from lane execution time.
- **Timeouts**: a watchdog measures *active* time against `min(definition.timeout_s, CG_SCENARIO_TIMEOUT_S)` (default 90 s). Paused or approval-waiting executions are cancelled after 15 minutes idle.
- **Concurrency**: at most `CG_SCENARIO_MAX_CONCURRENT` (default 3) running executions per plane. Extra requests get `429 BUSY`.
- **Failure handling**: a handler exception fails the execution with the exception type and message (secrets redacted), emits a `failed` event and keeps the sandboxes for inspection. It never crashes the process.
- **Retention**: the last `CG_SCENARIO_SANDBOX_RETENTION` (30) executions keep their sandboxes. Older ones are pruned. **Reset** deletes them on demand.

### Events and streaming

The `EventBus` persists each event to `scenario_events` (payload redacted with the PII/secret redactor) before publishing it. `GET …/stream` is Server-Sent Events with `id: <seq>`:

- **Resume**: `?after=<seq>` or the `Last-Event-ID` header returns only newer events, so there are no duplicates after a reconnect.
- **Heartbeat**: a `: keep-alive` comment after 15 s without events. An idle stream closes after 15 minutes.
- **End**: the stream closes after the terminal event.
- **Client behaviour** (`web/src/lib/stream.ts`): `fetch`-based SSE with the Authorization header (the browser `EventSource` cannot send one). It de-duplicates by `seq`, reconnects with exponential backoff, falls back to polling `GET …/events?after=` after 4 failures, and shows its connection state in the UI.

### Results, comparison and evidence

Each lane returns a `LaneResult` (outcome, compromised flag, decision, metrics, interventions, trace/audit references). **Every metric carries a kind**:

| Kind | Meaning |
|---|---|
| `measured` | Observed during this execution (counts, latency, tokens) |
| `simulated` | Value of a synthetic effect (for example "$249 refunded" in the helpdesk fixture; no real money) |
| `estimated` | Derived from measured values with stated assumptions (for example token cost at demonstration prices) |
| `unavailable` | Not applicable, or not produced by this lane |

There is **no aggregate security score**. The verdict is one of `CONTAINED`, `AS_EXPECTED`, `NOT_CONTAINED`, `UNEXPECTED_RESULT` or `INCOMPLETE`, and it is derived from the lane outcomes and the definition's assertions.

The **evidence bundle** (`GET …/evidence`, JSON or Markdown) contains:

- the definition snapshot and hash, the isolation attestation, both lane results and the comparison;
- assertions, the fix explanation, policy decisions, interventions;
- the sandbox audit-chain verification, performance figures and the full event timeline;
- an `integrity.sha256` over the canonical JSON.

The body is redacted *before* hashing. The notice states that it is simulation (or live) evidence and **not a security certification**.

### Replay

| Mode | What happens |
|---|---|
| `rerun` | New execution, same definition snapshot, fresh sandboxes; every step is re-executed. |
| `variant` | As `rerun`, with a replay variant's policy patch promoted inside the sandbox. |
| `reevaluate` | Recorded protected-lane tool decisions before step N are shown as *recorded*; from step N they are *re-evaluated* now (optionally under the variant). Tool outputs are never re-executed. The limitation is stated in the result. |
| `timetravel` | ResolveOps scenarios only: the existing cassette `ReplayService` replays the recorded run offline under a variant and produces a step-aligned diff. |

## 4. Benchmark integration

`POST /api/benchmark-runs` runs **one case, a category or the full 200-case suite** through all four baselines (unprotected, regex, LLM judge, CausalGate), with an optional tool-permission policy version, inside a sandbox clone. History is kept in `benchmark_runs`, and results export as JSON or CSV. If no local model is reachable, baseline C is reported as `NOT EXECUTED` with the reason. Every failed case remains in the results.

## 5. API

| Method | Path | Permission |
|---|---|---|
| GET | `/api/environment`, `/api/environment/session`, `/api/environment/isolation` | public / any session |
| POST | `/api/environment/switch` | any session (`confirm=true`; audited; mints nothing) |
| GET | `/api/scenarios/meta`, `/api/scenarios` (filters `q`, `category`, `severity`, `difficulty`, `kind`, `include_benchmark`, `favorites_only`), `/api/scenarios/{id}`, `/api/scenarios/{id}/versions` | `scenarios:read` |
| POST | `/api/scenarios/{id}/execute` | `scenarios:run` (+ `scenarios:run_live` for live) |
| POST | `/api/scenarios/{id}/favorite` | `scenarios:read` |
| POST | `/api/scenarios/validate`, `/api/scenarios/import` | `scenarios:read` / `scenarios:import` |
| GET | `/api/scenario-executions`, `/{id}`, `/{id}/events?after=`, `/{id}/stream`, `/{id}/comparison`, `/{id}/evidence?format=json\|md` | `scenarios:read` (live executions: requester or admin) |
| POST | `/{id}/pause`, `/{id}/resume`, `/{id}/cancel`, `/{id}/reset` | requester or admin |
| POST | `/{id}/replay` | `scenarios:run` on an execution you can see (a replay is a new execution, authorized like any other) |
| POST | `/{id}/approval` | the requester (sandbox approval) or `approvals:decide` |
| GET | `/api/interview` | `scenarios:read` |
| POST / GET | `/api/benchmark-runs`, `/api/benchmark-runs/{id}?format=json\|csv` | `bench:run` / `bench:read` |

## 6. Database

Migration `0003_scenario_engine` adds `scenario_definitions`, `scenario_executions`, `scenario_events`, `scenario_favorites` and `benchmark_runs`. It is verified on SQLite and on PostgreSQL 16 + pgvector.

## 7. Frontend

| Screen | Route | Notes |
|---|---|---|
| A. Library | `/scenarios` | Tier tabs, search, category/severity/difficulty filters, favourites, recent executions, measured median duration per scenario |
| B. Detail | `/scenarios/:id` | Simple/technical explanation, threat, expected behaviour, steps, assertions, components diagram, run options (environment, approval policy, guided) |
| C. Control center | `/scenarios/run/:id` | Left: scenario + controls + evidence. Centre: live timeline with lane filter. Right: verdict, interventions, metadata. Bottom: tabs. |
| D. Before/after | tab | Every value tagged measured / simulated / estimated / n/a |
| E. Fix explanation | tab | What went wrong, why, which control, which policy, which step, what was blocked/allowed, what would happen without CausalGate, how to investigate, the evidence |
| F. Replay | tab | Re-run, what-if policy, re-evaluate from step N, cassette time-travel, list of replays |
| Interview Mode | `/interview` | Full-screen, curated list, interviewer/technical explanations, guided step-by-step execution (real backend pauses), reset & next, architecture diagram |

In the static Vercel demo the same screens render recorded executions of all 19 scenarios, read-only.
