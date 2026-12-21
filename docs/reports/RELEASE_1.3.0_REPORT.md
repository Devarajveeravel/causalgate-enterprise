# Release report - CausalGate Enterprise v1.3.0

**Baseline:** v1.2.0 (`e0f2eee`, archive `causalgate-enterprise-1.2.0-e0f2eee.zip`). **Result:** v1.3.0; the detection
code is frozen at `cdc49fd`, later commits change the benchmark harness, API views, dashboard, scripts, documentation
and generated results. Archive, checksum and manifest: §H.

**Version decision:** 1.3.0 (minor). New features (OIDC/MFA, session revocation, distributed control, audit anchoring,
PKCS#11 signing, tenant provisioning, OpenTelemetry, Policy Playground, live decision stream, Evaluation Explorer,
GovernBench) and one behaviour change operators must notice: after a run has read untrusted text, a refund amount with no
system-of-record source now requires approval.

**Nature of this review:** a self-assessment by the author with executable evidence. No independent penetration test
was performed, and none is claimed.

---

## A. Release decision

| Profile | Decision | Conditions |
|---|---|---|
| A. Static portfolio showcase | **YES** | Deploy `web/` with the committed static `vercel.json`; the recorded data includes the Evaluation Explorer and GovernBench. |
| B. Public interactive demo | **YES, with conditions** | Live disabled, `CG_PUBLIC_DEMO=true`, behind the tested nginx edge, deny-all egress, persistent volume, monitoring. |
| C. Private live use | **YES, for a trusted internal team, with conditions** | Authenticating proxy (and optionally native OIDC with MFA, tested here only against a mock IdP), strong keys, short TTL, backups, audit anchoring to write-once storage; one process, or distributed control on PostgreSQL + Redis. |
| D. Commercial enterprise production / multi-tenant SaaS | **NO** | No independent security validation; OIDC, HSM and distributed control verified only against substitutes; one deployment per tenant instead of shared multi-tenancy. |

## B. What changed and why

| Area | Change | Driven by |
|---|---|---|
| Held-out discipline | heldout-v2 (273 cases) frozen before the detection work; 1.2.0 and 1.3.0 measured on identical inputs | the 1.2.0 report's request for a new held-out set |
| Detection | value provenance (untrusted-only, then positive provenance under taint); novelty and behavioural loop rules; quotation-aware data fields; stored-text rules; Unicode-tag, embedded-hex, ROT13-with-cue and spaced-letter decoding; fingerprint v2 with pin migration; cross-lingual retrieval bridge; new secret formats | heldout-v1 failures (in-plan amounts 4/4, loops 13/25, quoted-text false positives, multilingual refusals, reordered `required`) and GovernBench development sets |
| Benchmark | GovernBench v1 with sealed-set rotation, Governance Score, verifier, plugin interface | the need for an evaluation the author cannot tune against unseen |
| Identity and sessions | jti, revocation, cutoffs, OIDC code + PKCE, MFA-gated approvals | 1.2.0 blockers: no OIDC/MFA, no per-session revocation |
| Topology | distributed control over PostgreSQL + Redis | 1.2.0 blocker: single serving process |
| Audit | external anchors; PKCS#11 signer | 1.2.0 blockers: undetectable tail, file-based key |
| Operations | tenant silo provisioning, OpenTelemetry, Windows/kind/Trivy/SAST/fuzz CI jobs | roadmap |
| Demo | Policy Playground, live decision stream, Evaluation Explorer, SSO landing, sessions panel | request for a more interactive demo |

## C. Implementation notes

- Detection changes were developed only on development data (eval-v1, heldout-v1, GovernBench dev families, then each
  sealed set after it was burned). Each sealed set was committed before the change it measures; see docs/GOVBENCH.md for
  the commit order.
- Three per-encoding fix rounds moved unseen sealed sets by zero cases; the final class-level rules are the ones shipped.
- Three heldout-v2 false positives are deliberately left untouched to avoid tuning on held-out data.

## D. Verification

Full detail: docs/reports/TEST_REPORT.md.

| Check | Result |
|---|---|
| Backend tests SQLite / PostgreSQL 16 + Redis 7 | 442 passed, 5 skipped (services) / 447 passed, 0 skipped, coverage 88% |
| Browser suites | backend 23, static 4, cross-origin 4, public demo 3 - all passed |
| Attack Lab / regression benchmark | 51/51 / CausalGate 0/105 attacks, 0/95 FP |
| heldout-v2 (held out) | attack success 32/148 → 0/148; FP 16/125 → 3/125; critical 0/46 |
| GovernBench | GS core 98.79 [97.1, 100]; sealed-v3 94.51 (18/743 executed); verifier ok with input regeneration |
| External | AgentDojo 609/949 contained (model-free), benign utility 92/97; InjecAgent scanner 0/1054 |
| Load | paced policy p95 3.4-3.9 ms at 187 req/s; saturation p95 149-156 ms at ~870 req/s; 0 errors / 24,000 |
| Container / proxy / Kubernetes | 23/23 / 21/21 / 14 resources + tenant manifest valid (strict schemas) |
| SAST / fuzzing / audits | Bandit 0 medium-high; Schemathesis 0 server errors in 6,677 requests; 0 known vulnerabilities |
| Re-test from the extracted ZIP | all of the above reproduced from pass 1 (TEST_REPORT.md §9) |

### D.1 Problems found and fixed during this release

| Problem | Found by | Fix |
|---|---|---|
| Session cutoff at second resolution locked out an immediate re-login | tests | millisecond `iatm` claim; legacy tokens fail towards revocation |
| Schemathesis: 6 server errors (out-of-range integers, unknown policy version) | fuzzing | parameter bounds and 404 mapping, regression tests |
| Bandit medium findings: `nosec` markers one line off in multi-line SQL calls | SAST | markers moved to the reported lines |
| Audit-anchor test used SQLite-only syntax for the attacker simulation | PostgreSQL matrix | dialect-aware simulation; assertions unchanged |
| nginx test leaked its backend; a later run hit the leaked server | debugging an SSE failure | `exec` + busy-port pre-flight |
| `build_before_after.py` first version dropped two metrics | comparison against the original file | restored; regenerated file identical apart from the method text |
| Docs: tenant example missed `--domain`; sessions option name; polling interval | executing the documented commands | corrected |

## E. Performance

In-process policy p95 0.24 ms. HTTP paced p95 3.43-3.93 ms (target < 15 ms met); saturation p95 149-156 ms (not met;
queueing on one core). Versus 1.2.0 on the same host: saturation throughput rose from 437-662 to ~870 req/s.

## F. Security

docs/reports/SECURITY_REPORT.md and docs/reports/assurance/README.md. Residual risks: rule-based detectors (18/743
sealed-v3 variants execute), in-scope injections (AgentDojo), 2 s revocation propagation, unanchored tail, substitutes
for IdP/HSM/collector.

## G. Deployment

docs/DEPLOYMENT.md §§11-17 (OIDC, sessions, distributed control, anchoring, PKCS#11, tenants, OpenTelemetry) and
docs/DEPLOYMENT_CHECKLIST.md. Image: `docker build` (official bases in CI) or `make docker-local-base`.

## H. Release integrity

- **Version:** 1.3.0 (`pyproject.toml`, `causalgate.__version__`, `web/package.json`, image tag, manifests).
- **Archive:** `causalgate-enterprise-1.3.0-<short commit>.zip`; the commit is recorded in `RELEASE_MANIFEST.json`
  (`git_commit`). The ZIP SHA-256 is in the adjacent `.sha256` file and the delivery note (an archive cannot contain
  its own hash).
- **Manifest:** every file with size and SHA-256, file count, total bytes and a provenance block.
- **Verification:** `python scripts/verify_release.py <zip>` (checksum, CRCs, single top-level directory, counts, per-file
  hashes, forbidden paths such as `.env`, keys, databases, caches, build output).
- **Pass 1:** `causalgate-enterprise-1.3.0-8b3e0fe.zip`, SHA-256
  `78fea09d5277c3e47f611dc65510791185d7506e2a62f51bb071bd91983a63d6`, 712 files, `RESULT: VERIFIED`, fully re-tested from
  extraction (TEST_REPORT.md §9): both backend suites, all browser suites, Attack Lab, 9,156 evaluation decisions and
  every GovernBench score reproduced exactly.
- **Final archive:** pass 1 plus documentation of the re-test; the delivery note lists its hash, its verification
  result and the file-by-file comparison with pass 1.

## I. Known remaining work

**Blockers for commercial enterprise production (not for profiles A-C):** independent penetration test; tests against a
real IdP, a hardware HSM and a live OTel collector; cluster-level load and failover tests for distributed control;
shared-infrastructure multi-tenancy (today: one deployment per tenant).

**Roadmap:** independent sealed sets and held-out data from another author; a trained, quotation-aware classifier
evaluated on GovernBench sealed tracks; task-intent checks for AgentDojo-style in-scope injections; Braille/Morse-class
stored text and counter-padded loops (open on sealed-v3, to be measured on a new sealed set); SCIM provisioning; OPA/Cedar
policy export; running baseline C and LLM-judged RAGAS with a local model.

**Not tested externally:** no third party reviewed or attacked the system; Vercel, Kubernetes, GitHub Actions and Windows
paths were not executed on those platforms; official Docker Hub base images were not used.
