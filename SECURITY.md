# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 1.3.x | yes |
| < 1.3 | no - upgrade |

## Reporting a vulnerability

Please report privately through GitHub: **Security tab -> Report a vulnerability** (private vulnerability reporting).
Do not open a public issue for a vulnerability. Include the affected version or commit, the deployment profile
(static showcase, public demo, private operator), steps to reproduce, and the impact you observed.

This is a project maintained by one person. Reports are acknowledged on a best-effort basis, normally within a week;
fixes are released as patch versions with a note in the release report. Please allow a fix to ship before public
disclosure.

## Scope

In scope: authentication and session handling, the policy engine and MCP gateway, environment isolation (Demo/Live),
public-demo visitor isolation and quotas, audit-chain integrity within its documented threat model, the RAG access
controls, the container and deployment templates.

Known and documented limitations are not vulnerabilities by themselves - see docs/LIMITATIONS.md and
docs/THREAT_MODEL.md (for example: rule-based detectors can be evaded; the audit log is tamper-evident, not
tamper-proof; the bearer-token login must sit behind an authenticating proxy). A bypass that defeats a control the
documentation says should hold is in scope.

## What this project does not claim

No independent security certification, penetration test or compliance attestation has been performed. The security
evidence in docs/reports/ is a self-assessment with executable tests.

## Test data that looks like secrets

The datasets, tests and playground templates contain **synthetic** credentials (for example Stripe-format and
GitHub-format strings) so that the secret detector can be tested. None of them is a real credential. See
docs/reports/supply-chain/README.md.
