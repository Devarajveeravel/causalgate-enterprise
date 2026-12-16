# Architecture decision records

Format: context → decision → consequences. Status of all records: **accepted** (implemented in v1.0).

## ADR-001: Modular monolith, not microservices
**Context.** Five planes, one developer, a free-hosting target, and a requirement to run in one command.
**Decision.** One FastAPI process. Planes are separate packages wired through a `Container`; no plane imports another plane's internals except through its service class.
**Consequences.** One deployable unit and in-process latency (policy p95 0.31 ms). Splitting a plane out later means putting its service behind HTTP. Scaling is vertical plus replicas on Postgres.

## ADR-002: Build on the official MCP Python SDK
**Context.** MCP changes quickly (the 2026-07-28 stateless protocol, legacy handshake versions). A hand-rolled JSON-RPC implementation would drift.
**Decision.** Use `mcp==2.3.0`: the low-level `Server` for the gateway (so it can serve pinned definitions and set `_meta`), `MCPServer` for demo servers, and `Client` for upstreams. Bearer/Origin auth is enforced in ASGI middleware *before* the SDK.
**Consequences.** Protocol compliance comes from the SDK and is tested for each handshake version. CausalGate depends on SDK APIs, which are pinned and covered by protocol tests.

## ADR-003: SQLite by default, PostgreSQL/pgvector optional
**Context.** Zero-cost local runs versus multi-worker production.
**Decision.** SQLAlchemy 2 with Alembic. SQLite (WAL, FTS5, numpy vectors) is the default; migration `0002` adds tsvector/GIN and pgvector for Postgres. Budget reservation is a single conditional `UPDATE`, which works on both.
**Consequences.** Single-worker SQLite serializes writes; the chat path is limited by that under saturation (measured). The Postgres path has migrations and a compose profile but **was not executed in the development environment** (no Docker images available there).

## ADR-004: Deterministic rules plus structure, not an LLM judge, in the hot path
**Context.** Security decisions must be fast, explainable and reproducible for replay and audit.
**Decision.** Detectors are deterministic (decoding + patterns + scoring). The main defence against injection is *structural*: plan conformance, prerequisites, argument binding and autonomy limits. An LLM-judge baseline is supported for comparison only.
**Consequences.** Sub-millisecond decisions and exact replay. Novel phrasings can evade detectors; structural controls limit the damage. Known false positives occur on quoted attack text.

## ADR-005: Pin tool definitions and serve only the pinned copy
**Context.** Rug-pull attacks change a tool's description or schema after approval.
**Decision.** Canonical JSON → SHA-256 per tool. Any drift quarantines the whole server until a human re-approves. The gateway lists pinned definitions and validates arguments against pinned schemas.
**Consequences.** Drift can never reach a client model. Legitimate upstream upgrades require a re-approval step (by design).

## ADR-006: Enforce RAG authorization inside the retrieval query
**Context.** Post-filtering after top-k leaks through ranking, timing and "nothing found" differences, and risks bugs that send forbidden text to the model.
**Decision.** The ACL predicate is part of both the FTS5 and the dense candidate SQL. Superseded and injected chunks are excluded before fusion.
**Consequences.** Forbidden chunks are never loaded into memory for that principal. Dense search is brute-force numpy over permitted rows, which is fine at demo scale; an ANN index is on the roadmap.

## ADR-007: Hashing embedder default, neural embedder optional
**Context.** HuggingFace downloads may be blocked; there must be no paid embedding API.
**Decision.** A deterministic 384-dimension feature-hashing embedder is the default. FastEmbed (`[fastembed]` extra) can replace it.
**Consequences.** Fully offline and reproducible. Retrieval is lexical-dense, not semantic; this is stated in every report.

## ADR-008: HMAC chain plus Ed25519 checkpoints for audit
**Context.** Auditors need evidence that logs were not altered, without blockchain infrastructure.
**Decision.** Each entry's HMAC covers the previous HMAC plus the canonical entry. SQLite/Postgres triggers make the table append-only. Signed checkpoints can be exported off-host. Keys can be supplied externally.
**Consequences.** Tamper-evident, not tamper-proof: a holder of both the DB and the HMAC key can rewrite history after the last exported checkpoint.

## ADR-009: Record cassettes keyed by an HMAC of the raw input
**Context.** Replays must match the original calls exactly, but stored traces must not contain PII.
**Decision.** The cassette key is an HMAC of the *raw* canonical arguments; the stored copy is redacted. LLM steps can be replayed from recorded outputs. `as_of` time is preserved.
**Consequences.** Deterministic offline replay without storing PII. Policy re-evaluation in the replay debugger runs on redacted arguments, so detectors that depend on redacted values may differ (documented).

## ADR-010: Replays are simulations and never touch live systems
**Context.** Found during UI testing: a replay could open real approval requests, which could then be resumed live.
**Decision.** `CassetteBackend` never creates approvals; `resume` refuses replay runs.
**Consequences.** Replay is safe to give to analysts. Tests guard the regression.

## ADR-011: Static demo for the frontend host
**Context.** Free frontend hosting must not need a backend or secrets.
**Decision.** `scripts/export_static_demo.py` records 44 real API responses from a seeded run. `build:static` serves them read-only with a visible "recorded demo" banner.
**Consequences.** The public demo is honest (recorded data) and secret-free. Live features require the backend.

## ADR-012: Pure ASGI middleware and batched writes on the hot path
**Context.** The first load test measured 183 req/s with p95 763 ms on the policy endpoint.
**Decision.** Replace `BaseHTTPMiddleware` with pure ASGI, make auth dependencies async, cache virtual keys for 30 s, batch security events and usage records (100 ms / 256 items).
**Consequences.** The final saturation run measured 261 req/s. Usage-based token budgets are enforced with up to about 100 ms of lag; request budgets are exact (atomic `UPDATE`).
