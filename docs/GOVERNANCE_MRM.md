# Governance and model-risk management

> **Read this first.** This document maps CausalGate features to common AI-governance frameworks as *engineering evidence*. It is not legal advice, not a conformity assessment and not a certification. Whether a given deployment is in scope of a regulation (for example, whether a system is "high-risk" under the EU AI Act), and which application dates apply, must be decided by qualified counsel. CausalGate controls are one input to that work.

## 1. Control inventory

| Control | Mechanism | Evidence produced |
|---|---|---|
| C1 Versioned configuration | Prompt, routing and tool-permission registries with immutable versions and per-environment deployments | `registry_versions`, `deployments`, `/api/governance/registry/*` |
| C2 Change control | Proposal → two distinct approvers (author excluded) → golden evaluation → promotion | `change_proposals`, `proposal_approvals`, `golden_eval_runs`, audit entries |
| C3 Pre-deployment testing | 20 golden tool-policy invariants; golden RAG questions; servability checks for routing | Golden run details with per-case pass/fail |
| C4 Runtime enforcement | 7-stage cascade, default deny, autonomy classes, run limits | Per-decision reason codes on every run step and security event |
| C5 Human oversight | Independent, single-use approvals bound to tool + argument hash + run | `approval_requests` with requester, approver, timestamps |
| C6 Data access control | Pre-retrieval ACL on clearance, department and role; document versioning | Retrieval traces showing only permitted chunk IDs |
| C7 Privacy | PII/secret redaction in traces, cassettes, audit and UI; cache bypass on PII | Redaction counts in run metadata |
| C8 Record keeping | Append-only HMAC chain, Ed25519 checkpoints, evidence bundle export | `POST /api/governance/audit/verify`, `POST /api/governance/audit/checkpoint`, `GET /api/governance/evidence` |
| C9 Reproducibility | Cassettes, deterministic replay, policy-diff explanations | Replay runs and Markdown replay reports |
| C10 Testing and monitoring | Attack Lab (51), benchmark (200), unit/integration tests (200), drift detection | `evals/results/latest`, Attack Lab results table, drift events |

## 2. NIST AI RMF 1.0 mapping

| Function | Category (abridged) | CausalGate evidence |
|---|---|---|
| GOVERN | Policies, roles and accountability are defined | Role/permission map (`auth.py`); two-person rule (C2); audit (C8) |
| GOVERN | Change and third-party risk are managed | C2; MCP pinning and quarantine for third-party tools (ADR-005) |
| MAP | Context, intended use and limitations are documented | `AI_PRD.md`, `LIMITATIONS.md`, `THREAT_MODEL.md` |
| MAP | Risks to individuals (privacy) are identified | C6, C7; threat model TB4 |
| MEASURE | Systems are tested for security and resilience | Attack Lab, benchmark with baselines and threats to validity, load test |
| MEASURE | Performance is tracked with documented methodology | `BENCHMARK_REPORT.md` with environment, commit and dataset hash |
| MANAGE | Risks are prioritized and responded to | Autonomy classes; approvals; quarantine; replay before policy changes |
| MANAGE | Incidents are documented and post-deployment monitoring runs | Security events, drift events, replay reports, evidence export |

## 3. EU AI Act: article-level engineering support

| Article (topic) | How CausalGate can support the obligation | Gaps the deployer still owns |
|---|---|---|
| Art. 9 (risk management system) | Threat model; golden gates; Attack Lab as recurring tests | Organizational risk process, residual-risk acceptance |
| Art. 10 (data and data governance) | Versioned knowledge base; access controls; poisoning exclusion | Dataset representativeness, bias examination |
| Art. 11 (technical documentation) | Architecture, ADRs, benchmark report, completion report | Annex IV completeness |
| Art. 12 (record-keeping) | Automatic logging of each decision with tamper-evident chain | Retention periods, log access policy |
| Art. 13 (transparency to deployers) | Reason codes, citations, limitations document | Instructions for use for the specific system |
| Art. 14 (human oversight) | Approval gates, red/amber autonomy, quarantine, kill switch via policy | Staffing, training and authority of overseers |
| Art. 15 (accuracy, robustness, cybersecurity) | Detectors, pinning, SSRF/path/shell controls, measured ASR/FPR | Independent testing, accuracy declarations |
| Art. 17 (quality management) | CI pipeline, change control, test reports | QMS documentation and audits |
| Art. 72 (post-market monitoring) | Security and drift events, replay, benchmark re-runs | Monitoring plan and reporting |

## 4. Model-risk management (SR 11-7-style lifecycle)

| Lifecycle stage | Practice | CausalGate support |
|---|---|---|
| Development | Document purpose, design, limitations | PRD, ADRs, limitations |
| Validation | Independent testing against baselines | Benchmark A/B/C/D with dataset hash; failed cases listed |
| Implementation | Controlled promotion | Golden gate + two-person approval per environment |
| Use | Monitoring of performance and overrides | Approvals, blocks and false positives visible per run and per category |
| Change | Re-validation on material change | Replay old incidents under a proposed policy before promotion |

## 5. Operating cadence (recommended)

- **Per change:** golden evaluation, two approvals, and a replay of the last 20 relevant runs under the candidate policy.
- **Weekly:** review blocks and escalations; label false positives; tune thresholds.
- **Monthly:** Attack Lab plus benchmark re-run; export a signed checkpoint off-host; verify the chain.
- **Quarterly:** threat-model review; key rotation; access review of approver roles.

## 6. Evidence bundle contents

`GET /api/governance/evidence` (permission `evidence:export`; the Governance page has an *Export evidence bundle* button) returns a ZIP with:
`manifest.json`, `audit_verification.json`, `audit_recent.json` (last 500 entries), `registry_catalog.json`, `registry_history.json`, `governance_proposals.json`, `golden_evaluations.json`, `approvals.json`, `attack_lab_results.json`, `security_decision_counts.json`, `mcp_servers.json`, `drift_events.json` and `checkpoint_public_key.pem`.
The manifest carries a disclaimer that the bundle is engineering evidence, not a certification. Exporting is itself audited (`evidence.exported`). Checkpoint signatures can be verified offline with the public key alone.
