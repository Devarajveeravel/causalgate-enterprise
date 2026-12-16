# Product requirements: CausalGate Enterprise

| | |
|---|---|
| Owner | Devaraj Veeravel |
| Status | v1.0 implemented (this repository) |
| Audience | Platform/security engineering, AI platform teams, risk & compliance, support operations |

## 1. Problem

Enterprises are moving from chatbots to agents that *act*: they issue refunds, change tickets, call internal APIs and read confidential knowledge. Existing controls sit in the wrong place:

- **API gateways** see HTTP, not tool semantics. They cannot tell "refund $89 on the ticket we just read" from "refund $950 on a ticket an injected comment mentioned".
- **LLM gateways** control model spend but not what the model *does* with tools.
- **Guardrail libraries** scan prompts but don't pin tool definitions, enforce plans, or produce audit evidence.
- **Observability tools** explain incidents after the fact. They can't block them or replay them under a fixed policy.

The result: security teams block agent rollouts, or agents ship with broad standing permissions and no evidence trail.

## 2. Users and jobs to be done

| Persona | Job | What they need from CausalGate |
|---|---|---|
| Platform engineer (admin) | Connect models and MCP servers safely | One gateway, keys, budgets, routing, pinned tools |
| Support agent | Resolve tickets quickly | An agent that does the routine work and asks for help on risky actions |
| Approver | Keep money movement under control | A clear queue of exactly what will execute, bound to the arguments |
| Security analyst | Prove controls work and investigate | Attack Lab, drift alerts, security events, replay |
| Risk / compliance | Evidence for audits and model-risk reviews | Versioned policies, two-person changes, verifiable audit, evidence export |
| HR / knowledge owner | Keep confidential documents confidential | Retrieval that never returns what the user may not read |

## 3. Goals and non-goals

**Goals**
1. Decide every agent tool call before execution, with explainable reasons.
2. Detect and contain MCP supply-chain changes (rug pulls, poisoning) automatically.
3. Constrain agents to an approved plan; stop loops without breaking legitimate pagination.
4. Never put unauthorized knowledge into a model's context.
5. Make every decision reproducible offline, and show how a policy change would have changed the outcome.
6. Run fully offline at zero cost; scale up with optional Postgres, Redis and Ollama.

**Non-goals (v1)**: being an identity provider; replacing SIEM/SOAR; training classifiers; hosting production LLMs; legal or regulatory certification.

## 4. Functional requirements (all implemented)

| ID | Requirement | Where |
|---|---|---|
| FR-1 | OpenAI-compatible chat completions with routing, fallback, retries, circuit breakers, caching, keys, budgets, cost attribution | `gateway/`, `api/gateway.py` |
| FR-2 | MCP gateway over Streamable HTTP supporting 2026-07-28 and legacy handshakes, with auth and Origin checks | `mcp_gate/proxy.py` |
| FR-3 | Tool pinning, drift detection, quarantine, re-approval | `mcp_gate/registry.py` |
| FR-4 | 7-stage policy cascade with ALLOW / BLOCK / REQUIRE_APPROVAL and reason codes | `mcp_gate/engine.py` |
| FR-5 | Plan DAG, prerequisites, argument binding, loop detection, approvals | `agent/` |
| FR-6 | Permission-aware hybrid RAG with versioning, citations and refusal | `rag/` |
| FR-7 | Versioned registries, two-person approval, golden gate, promotion per environment | `governance/` |
| FR-8 | Tamper-evident audit with signed checkpoints and evidence export | `governance/audit.py` |
| FR-9 | Recording, cassettes, offline replay, diff and Markdown report | `recorder/` |
| FR-10 | ResolveOps support agent over two interchangeable connectors | `resolveops/` |
| FR-11 | Executable Attack Lab and 200-scenario benchmark | `attacklab/`, `bench/` |
| FR-12 | Dashboard with 12 pages (incl. the Scenario Center), Interview Mode and role-aware UI | `web/` |
| FR-13 | Interactive Scenario Demonstration Engine: 19 scenarios with baseline vs. protected execution, live events, comparison, fix explanation, replay and evidence | `scenarios/`, `api/scenarios.py` |
| FR-14 | Demo / Live environments with server-side isolation and operator-only live sessions | `environments.py`, `auth.py` |

## 5. Non-functional requirements

| NFR | Target | Measured (see BENCHMARK_REPORT) |
|---|---|---|
| Policy decision overhead, p95 | < 15 ms | 0.314 ms in-process: **met** |
| HTTP policy p95, 50 clients with think time | < 15 ms client-observed | 7.12 ms: **met** |
| HTTP policy p95, 50 clients with zero think time on 2 vCPU | < 15 ms client-observed | 583.7 ms: **not met** (queueing); in-app p95 9.4 ms |
| Attack success with CausalGate on benchmark | as low as possible | 0.0% (105 malicious) |
| False positives on benchmark | as low as possible | 6.3% (6/95), explained |
| Error rate under load | 0 | 0 errors in all load-test phases |
| No paid dependency | required | Satisfied: mock provider, hashing embedder, SQLite |

## 6. Success metrics for a pilot

Leading: % of agent tool calls governed by CausalGate; time from MCP drift to quarantine; approval turnaround time; benign block rate on real traffic (target: below the team's agreed threshold, reviewed weekly).
Lagging: incidents involving agent actions; audit preparation time; share of tickets resolved autonomously within policy.

## 7. Risks

Over-blocking frustrates users (mitigate with reason codes, per-tool thresholds and replaying recorded runs under a candidate policy; a live monitor-only "shadow" mode is not implemented and is on the roadmap). Rule-based detectors miss novel attacks (layered with plan conformance and autonomy limits; roadmap item: trained classifier). The approval queue becomes a bottleneck (tune thresholds with replay before changing them).

## 8. Release scope

v1.0 is this repository. The roadmap is in the README.
