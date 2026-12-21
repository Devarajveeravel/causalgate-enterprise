# Supply-chain artefacts (v1.3.0)

Generated from the pinned dependency sets of this release on 2026-12-21. Re-generate with the commands below; nothing
here is hand-edited.

| File | Tool | What it covers |
|---|---|---|
| `sbom-python.cdx.json` | cyclonedx-bom: `cyclonedx-py requirements requirements.lock` | CycloneDX 1.6 SBOM of the 150 pinned Python packages |
| `sbom-web.cdx.json` | npm: `npm sbom --sbom-format cyclonedx --omit dev` | CycloneDX 1.5 SBOM of the 46 production web packages |
| `pip-audit.json` | pip-audit 2.10.1: `pip-audit -r requirements.lock --no-deps --disable-pip` | 150 packages, **no known vulnerabilities** at generation time |
| `npm-audit-prod.json`, `npm-audit-all.json` | `npm audit [--omit=dev] --json` | **0** advisories (production and all packages) |
| `licenses-python.json` | pip-licenses (`--python .venv/bin/python`) | Licence per installed package, 151 entries (long licence texts truncated) |
| `licenses-web.json` | derived from `web/package-lock.json` | Licence per web package: 48 production, 80 development |
| `image-os-packages.tsv` | `dpkg-query -W` inside `causalgate-enterprise:1.3.0` | 111 OS packages of the image (Ubuntu 24.04 substitute base) |

## Licence review

- Python: permissive licences (MIT, BSD, Apache-2.0, ZPL, MPL-2.0, PSF, MIT-0) except `psycopg` / `psycopg-binary`
  (**LGPL-3.0-only**). They are used unmodified as a dynamically imported driver for the optional PostgreSQL
  profile; LGPL obligations apply if you redistribute a modified psycopg. matplotlib (optional `charts` extra) uses
  its own permissive PSF-style licence. The `otel` and `hsm` extras (OpenTelemetry, python-pkcs11) are Apache-2.0 / MIT.
- Web production bundle: MIT, ISC, BSD-3-Clause only. MPL-2.0 appears only in development tooling.

## Secret scan

`detect-secrets 1.5.0` over every tracked file (lock files, SBOMs, recorded demo data and result files excluded):
26 files flagged, all reviewed by hand. None is a real credential:

- ephemeral CI/test database passwords (`cgtest`, `pw`, `postgres`, `cg`) and the labelled local-only compose password
  `causalgate-dev-only`;
- AWS's own documentation example key `AKIAIOSFODNN7EXAMPLE` used as detector test data;
- synthetic tokens in datasets, scenario definitions, playground templates and tests (`ghp_Zk3...`, `ghp_ABCD...`,
  `sk-proj-AbCd...`, the repetitive `sk_live_Q7fQ7f...` in heldout-v2, and Stripe's published documentation example
  key with a `sk_live_` prefix in one playground template);
- SHA-256 values in manifests, GovernBench fingerprint prefixes in tests, the pinned InjecAgent commit id, and the
  ROT13 alphabet in the decoder;
- the Kubernetes `secretName:` references (names, not values) and a test password literal (`hunter2-very-secret`).

The scanner's Stripe plugin tried to verify the synthetic Stripe-format strings online; this environment's proxy
refused those connections, so nothing was sent.

**Publishing note.** GitHub push protection may flag the synthetic Stripe-format strings (10 in
`evals/datasets/causalgate-heldout-v2.jsonl`, plus `src/causalgate/playground.py`, `src/causalgate/bench/heldout_v2.py`,
`tests/test_detection_v13.py`, `examples/govbench_keyword_guard.py` and the static-demo snapshot of the playground
templates). They are test data for the secret detector; the held-out file is frozen by a SHA-256 manifest and must not be
edited. Mark them as test data / false positive when GitHub asks.

No `.env`, private key, database or generated key file is tracked (`scripts/verify_release.py` refuses them).

## Coverage limits

- The scanners see published advisories only; they do not find unknown vulnerabilities or malicious packages.
- The image was not scanned with an image vulnerability scanner here (Trivy needs its database from the network); CI
  runs Trivy on the official-base image. `image-os-packages.tsv` lists the OS packages so they can be checked offline.
