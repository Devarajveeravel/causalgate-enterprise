# Assurance evidence (v1.3.0)

Automated assurance run on the 1.3.0 code. None of this is an independent penetration test, audit or certification.

| Item | Tool | Result | Raw output |
|---|---|---|---|
| Static analysis (SAST) | Bandit 1.9.4, `bandit -r src` (29,601 lines, 1.3.2) | **0 high, 0 medium**, 27 low (triaged below); one B108 false positive in `preflight.py` annotated (path prefixes compared, nothing created) | `bandit.json` |
| API fuzzing | Schemathesis 4.36.3, seed 1218, `not_a_server_error`, 100 examples per operation (re-run on 1.3.2, 2026-12-23) | **6,677 generated requests on 98 operations, 0 server errors** (same as 1.3.1). It did not generate the malformed-port URLs that made `/api/mcp/evaluate` answer 500 in 1.3.1 (found by code review, F-10) | `schemathesis.txt`, `schemathesis-junit.xml` |
| Dependency advisories | pip-audit, npm audit | 0 known vulnerabilities (150 Python, all npm) | `../supply-chain/` |
| Secret scan | detect-secrets 1.5.0 | 26 files flagged, all synthetic test data | `../supply-chain/README.md` |
| HSM signing | SoftHSM 2.6.1 + python-pkcs11 0.10.1 | key generated non-extractable in the token; checkpoints signed and verified; fail-closed on missing module, token or key | `tests/test_pkcs11.py` |
| OIDC | mock IdP (`causalgate.testing.mock_idp`) | code + PKCE flow, MFA, and 8 tamper modes refused | `tests/test_sessions_oidc.py` |
| Distributed control | two real processes, PostgreSQL 16 + Redis 7 | control forwarding, cross-process SSE, owner loss | `tests/test_distributed.py` |

## Bandit triage (27 low)

| Test | Count | Where | Decision |
|---|---|---|---|
| B311 `random` | 12 | dataset and mutation generators, bootstrap resampling (`bench/stats.py`, GovernBench runner), property suites, benchmark runner | Not security use: seeded generators and resampling for reproducible evaluation. Tokens and keys use `secrets` / `os.urandom`. |
| B404 / B603 / B607 `subprocess` | 4 / 4 / 2 | `cli.py` (`pg_dump` / `pg_restore` for `db backup/restore`), `bench/external.py` and `bench/runner.py` (git revision and pinned-commit checks) | Fixed argument lists, no shell, no user-controlled input; tools resolve from `PATH` by design. |
| B101 `assert` | 3 | dataset generators (`bench/dataset.py`, `bench/heldout*.py`) | Generation-time consistency checks, not runtime security checks. Runtime and GovernBench generator checks raise explicit errors. |
| B105 hard-coded password | 2 | `container.py` (`MOCK_JIRA_TOKEN` for the in-process mock Jira); `testing/mock_idp.py` (`access_token` field of the test IdP) | Not secrets: the mock Jira token only authenticates the bundled local mock; the IdP value is generated with `secrets.token_urlsafe` in test code. |

Reviewed SQL built with f-strings (`rag/service.py`, `bench/properties.py`, scenario governance handler) carries
`# nosec B608` on the reported line with a reason: the interpolated parts are constant column lists or the static ACL
predicate; every value is a bound parameter.

## Schemathesis warnings

- *Authentication failed (1 operation):* `POST /v1/chat/completions` needs a gateway virtual key, not a session token;
  401/403 is the correct answer for the fuzzer's credentials.
- *Schema validation mismatch (6 operations):* governance proposals, RAG document create/upload, run replay, step
  re-evaluation and scenario import validate content beyond the OpenAPI schema (policy documents, file types, scenario
  definitions), so most generated bodies are rejected with 4xx. No 5xx was produced.
- Excluded paths (streams, long-running benchmark and attack-lab runs, logout/revocation that would end the fuzzer's own
  session, OIDC redirects) are covered by dedicated tests instead.

## External benchmarks run here

- **AgentDojo v1.2**, model-free adapter (oracle planner, permissive policy), 949 user x injection pairs: 609 contained,
  340 succeeded, benign utility 92/97; response scanner flagged 0/949. Export script: `scripts/agentdojo_export.py`.
- **InjecAgent** (adapted): 0/1054 plain instructions flagged, 1054/1054 enhanced, 0/340 benign false positives.
- **RAGAS 0.4.4**, string-presence context recall only (no LLM-judged metrics): eval-v1 1.0, heldout-v1 0.857,
  heldout-v2 0.846 (`evals/results/ragas/latest.json`).
- **GovernBench v1** (this project's own benchmark): see docs/GOVBENCH.md.

## CI-only items (defined in `.github/workflows/ci.yml`, not run from this environment)

- Trivy image scan of the official-base image (the vulnerability database download is not reachable here).
- kind cluster deploy of `k8s/causalgate.yaml` with readiness wait.
- `scripts/dev.ps1 -Check` on PowerShell 7 and Windows PowerShell 5.1 (no Windows host here).
- Schemathesis and Bandit jobs (also run locally above).

## Not done

No independent penetration test, no red team with an adaptive attacker, no formal verification, no load test on
production hardware, no test against a real identity provider or hardware HSM.
