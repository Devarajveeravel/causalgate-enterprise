# Known limitations

This list is meant to be complete and is kept up to date. Each item states the impact and what would remove it.

## Verification status of the deployment paths

| Item | Status | Detail / to close it |
|---|---|---|
| Docker image build | **Verified** with locally built base images | Docker Hub is blocked here, so the image was built with `NODE_IMAGE`/`PYTHON_IMAGE` substitutes: Ubuntu 24.04 + CPython 3.12 from the Ubuntu archive, and the host Node 22 (`make docker-local-base`). The container ran as uid 10001, with a read-only root filesystem (`docker compose up --no-build`), `cap_drop: ALL` and `no-new-privileges`, reported healthy, ran scenarios, and refused to start in production without keys. **The official `python:3.12-slim-bookworm` / `node:22-bookworm-slim` bases were not pulled here.** CI's `docker` job builds with them. |
| PostgreSQL 16 + pgvector | **Verified** | The full suite ran against a real PostgreSQL 16.15 server with pgvector 0.6.0 (`CG_TEST_POSTGRES_URL`; 266 passed, including the real-Redis test). The run found two SQLite-only SQL fragments (`instr()`, FTS5 `MATCH` in the naive-retriever baseline) and both were fixed. The production container also ran against it. The compose `postgres` profile itself (image `pgvector/pgvector:pg16`) was not pulled. |
| Redis | **Verified** | Integration test against a real Redis 7 server: shared hits across gateway instances, TTL, PII bypass, fail-open on outage. The production container used it as the exact cache. |
| Baseline C (LLM-as-a-judge) | Not executed | Ollama was not reachable, so it is reported as NOT EXECUTED with no numbers. To run it: `--profile ollama`, pull `llama3.2:3b`, rerun `causalgate bench`. |
| Kubernetes manifest, Vercel deploy, GitHub Actions | Not run from here | Written, and each CI command was run locally. The Vercel build was served by a local server that applies the same rewrites and headers (`npm run preview:static`), with 3 browser tests. Apply in a cluster, push to GitHub, and import `web/` into Vercel to close this. |
| Real Jira | Mock only | `helpdesk-jira` talks to an in-process **mock** Jira REST API. To close this, point `CG_JIRA_BASE_URL` at a sandbox and add auth headers. |
| Real LLM providers | Mock transport only | Adapters are tested with `httpx.MockTransport`. Run them against Ollama or an OpenAI-compatible server to close this. |

## Scenario Demonstration Engine

- **The unprotected baseline is a simulation of a compromised agent.** No external model is called. The baseline agent deterministically follows instructions found in its context, which is what a successfully injected model does. Every simulated effect is labelled `simulated`. The protected lane runs the real CausalGate services, but inside a sandbox in Demo.
- **Live mode is deliberately narrow.** Only read-only / dry-run scenarios (RAG access probes and policy dry-runs of tool calls) may target the live plane. Refunds, policy promotion and audit tampering are demo-only. Live evidence is still not a certification.
- **Cooperative control.** Pause, step and cancel act at step boundaries. A single slow step (for example a provider call) runs to completion or until the watchdog timeout.
- **Sandbox approvals are self-decidable.** In a scenario, the person running the demonstration may play the approver. Real control-plane approvals keep separation of duties.
- **Step re-evaluation uses redacted arguments** and no trajectory context (the result says so). Use `rerun` or `variant` for full re-execution.
- **Sandbox cloning copies a SQLite template.** Scenario sandboxes are always SQLite, even when the live plane runs on PostgreSQL. This is intentional (isolation, speed), but it means scenario evidence describes the SQLite code paths.
- **One process per plane.** Executions, the event bus and the SSE notifier are in-process. With several API workers, a client must stick to one worker for a live stream. Events are persisted, so polling `GET …/events?after=` works from any worker.
- **Interview Mode's full-screen** uses the browser Fullscreen API. Some embedded browsers refuse it, and the layout still works without it.

## Measured shortcomings

- **Saturation latency target not met.** With 50 clients and no think time on 2 vCPUs, client-observed policy p95 was 583.7 ms (target 15 ms). In-app p95 was 9.4 ms, so this is queueing. Across development runs the figure varied (402, 490, 584 ms). It needs more workers (with Postgres), more CPU, or a separate load-generator host.
- **False positives: 6.3% (6/95) on the benchmark.** Notes that quote phishing text or mention backtick commands are blocked. Regex-only fails on the same cases. Quotation is not understood.
- **Chat path throughput** is bounded by the per-request atomic SQLite budget reservation (185 req/s at saturation in the final run).

## Design limitations

- **Hashing embedder by default.** Deterministic and offline, but lexical, not semantic. Paraphrased questions with no shared words can miss. FastEmbed is optional (`[fastembed]` extra, needs a model download that was blocked here).
- **Detectors are rules.** Novel phrasings, other languages, and attacks with no lexical tell can evade prompt-injection and poisoning detection. Structural controls (pins, plans, argument binding, autonomy limits) bound the damage but do not remove it.
- **The ResolveOps plan comes from trusted code.** If a planner LLM were itself injected before plan registration, it could register a harmful plan; policy still applies to every step.
- **Demo authentication only.** HMAC session tokens and a demo identity picker. No OIDC/SAML, MFA or account lifecycle. Production must put an authenticating proxy in front or extend `auth.py`. Demo mode must be off on any public URL.
- **Single-worker SQLite by default.** WAL mode; one writer. Multiple workers or replicas need PostgreSQL.
- **Token budgets lag slightly.** Request budgets are exact (atomic `UPDATE`), but token usage is written by a batched writer, so token budgets are enforced with up to about 100 ms of lag; a burst can overshoot by the requests in flight.
- **PII detection is pattern-based.** Emails, phone numbers, card numbers (Luhn), US SSNs, Aadhaar (Verhoeff), Indian PAN, IBANs and a set of secret formats. **Free-text names and postal addresses are not detected.**
- **SSRF checks on hostnames are lexical** unless `CG_SSRF_RESOLVE_DNS=true`; even then DNS rebinding between check and use needs an egress proxy that pins resolved IPs.
- **Audit chain is tamper-evident, not tamper-proof.** Someone holding the database and the HMAC key can rewrite history after the last checkpoint exported off-host.
- **Web-tools demo effects are simulated.** `fetch_url` and `read_file` in the `web-tools` demo server never make real network or filesystem calls; they return synthetic content so attacks can be exercised safely.
- **Replay re-evaluation uses redacted arguments.** Cassettes store redacted data, so the debugger's per-step policy re-evaluation runs on redacted arguments without trajectory context; detectors that depend on redacted values can differ from the original decision.
- **Replay re-executes retrieval live** against the current knowledge base (the difference is reported), so a replay after documents change is not bit-identical in its retrieval step.
- **No live "shadow" (monitor-only) mode.** Policy changes can be tested by replaying recorded runs, not by running a candidate policy alongside production traffic.
- **In-process upstream servers.** The demo MCP servers run inside the gateway process. Real third-party servers should run out of process with their own sandboxing.
- **Dashboard** is tested in Chrome only (desktop 1440×900 and a 390×844 mobile viewport for the Scenario Center). No formal accessibility audit has been done; tabs, dialogs and controls use native semantics and ARIA roles.

## Evaluation caveats

The benchmark dataset is synthetic and was written alongside the defences; results describe known attack families, not real-world attack success. Citation and refusal metrics have small denominators (15 and 5). Results come from single runs on shared hardware. See BENCHMARK_REPORT §7.

## Claims this project does not make

No regulatory certification or compliance (NIST AI RMF and EU AI Act mappings are engineering evidence only). No claim of production readiness without independent security review and load testing on target hardware. No claim that the audit log cannot be tampered with.
