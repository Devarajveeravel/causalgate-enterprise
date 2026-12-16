# Known limitations

This list is meant to be complete and is kept up to date. Each item states the impact and what would remove it.

## Not verified in the development environment

| Item | Detail | To close it |
|---|---|---|
| Docker image build | Docker Hub was blocked by the sandbox network proxy, so `docker build` and `docker compose up` could not pull base images. Container-equivalent checks passed (`scripts/verify_container_stages.sh`), and `docker compose config` is valid for all profiles. | Run `make docker && make compose` where the registry is reachable; CI's `docker` job does this. |
| PostgreSQL / pgvector path | Migration `0002` contains the tsvector/GIN, pgvector and plpgsql trigger DDL; the compose profile exists. Not executed. | `docker compose --profile postgres up`, then run the test suite with `CG_DATABASE_URL` set. |
| Baseline C (LLM-as-a-judge) | Ollama was not reachable; reported as NOT EXECUTED with no numbers. | `--profile ollama`, pull `llama3.2:3b`, rerun `causalgate bench`. |
| Kubernetes manifest, Vercel deploy, GitHub Actions | Written, but not applied/deployed/run from this environment. Each individual CI command was run locally. | Apply in a cluster; push to GitHub; import `web/` into Vercel. |
| Real Jira | `helpdesk-jira` talks to an in-process **mock** Jira REST API (Jira-shaped endpoints and payloads). It is not tested against Atlassian Jira. | Point `CG_JIRA_BASE_URL` at a sandbox and add auth headers to the connector. |
| Redis | The Redis exact cache is tested against `fakeredis`, not a real Redis server. | `docker compose --profile redis up` with `CG_REDIS_URL`. |
| Real LLM providers | Adapters are tested with `httpx.MockTransport` only. | Run against Ollama or an OpenAI-compatible server. |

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
- **Dashboard** is tested in Chrome only; no formal accessibility audit.

## Evaluation caveats

The benchmark dataset is synthetic and was written alongside the defences; results describe known attack families, not real-world attack success. Citation and refusal metrics have small denominators (15 and 5). Results come from single runs on shared hardware. See BENCHMARK_REPORT §7.

## Claims this project does not make

No regulatory certification or compliance (NIST AI RMF and EU AI Act mappings are engineering evidence only). No claim of production readiness without independent security review and load testing on target hardware. No claim that the audit log cannot be tampered with.
