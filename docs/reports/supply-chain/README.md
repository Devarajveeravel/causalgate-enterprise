# Supply-chain artefacts (v1.2.0)

Generated from the pinned dependency sets of this release. Re-generate with the commands below; nothing here is
hand-edited.

| File | Tool | What it covers |
|---|---|---|
| `sbom-python.cdx.json` | cyclonedx-bom 9.0.2: `cyclonedx-py requirements requirements.lock` | CycloneDX 1.6 SBOM of the 139 pinned Python packages |
| `sbom-web.cdx.json` | npm: `npm sbom --sbom-format cyclonedx --omit dev` | CycloneDX 1.5 SBOM of the 46 production web packages |
| `pip-audit.json` | pip-audit 2.10.1: `pip-audit -r requirements.lock --no-deps --disable-pip` | 139 packages, **no known vulnerabilities** at generation time |
| `npm-audit-prod.json`, `npm-audit-all.json` | `npm audit [--omit=dev] --json` | **0** advisories (production and all packages) |
| `licenses-python.json` | pip-licenses (`--python .venv/bin/python`) | Licence per installed package (long licence texts truncated) |
| `licenses-web.json` | derived from `web/package-lock.json` | Licence per web package, production and development |

## Licence review

- Python: permissive licences (MIT, BSD, Apache-2.0, ZPL, MPL-2.0) except `psycopg` / `psycopg-binary`
  (**LGPL-3.0-only**). They are used unmodified as a dynamically imported driver for the optional PostgreSQL
  profile; LGPL obligations apply if you redistribute a modified psycopg. matplotlib (optional `charts` extra) uses
  its own permissive PSF-style licence.
- Web production bundle: MIT, ISC, BSD-3-Clause only. MPL-2.0 appears only in development tooling.

## Secret scan

`detect-secrets 1.5.0` over every tracked file (lock files, SBOMs, recorded demo data and result files excluded):
16 files flagged, all reviewed by hand. None is a real credential:

- ephemeral CI/test database passwords (`cgtest`, `pw`, `postgres`) and the labelled local-only compose password
  `causalgate-dev-only`;
- AWS's own documentation example key `AKIAIOSFODNN7EXAMPLE` used as detector test data;
- synthetic tokens in the held-out dataset and tests (`ghp_Zk3...`, `sk-proj-AbCd...`);
- SHA-256 values in manifests and the pinned InjecAgent commit id;
- the Kubernetes `secretName:` references (names, not values).

No `.env`, private key, database or generated key file is tracked (`scripts/verify_release.py` refuses them).

## Coverage limits

- The scanners see published advisories only; they do not find unknown vulnerabilities or malicious packages.
- The container image was not scanned with an image scanner (none was available offline). Its Python packages are
  the same pinned set as `sbom-python.cdx.json`; OS packages of the substitute base image are not inventoried here.
