"""Build and verify the consolidated source release ZIP.

The archive contains exactly the files tracked by git at HEAD (so virtual environments, node_modules, build output,
local databases, keys and caches can never slip in), plus ``RELEASE_MANIFEST.json`` with the commit, a per-file
SHA-256 list and the verification result. After writing, the script re-opens the archive, checks CRCs, compares
every file against the manifest, checks required and forbidden paths, extracts it to a temporary directory and
compares the extracted tree with the git tree. It then writes ``<zip>.sha256`` in ``sha256sum`` format.

Usage: python scripts/package_release.py [--out dist] [--allow-dirty]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
NAME = "causalgate-enterprise"
REQUIRED = [
    "README.md",
    "LICENSE",
    "pyproject.toml",
    "requirements.lock",
    "Dockerfile",
    "docker-compose.yml",
    "Makefile",
    ".env.example",
    "k8s/causalgate.yaml",
    ".github/workflows/ci.yml",
    "src/causalgate/app.py",
    "src/causalgate/db/migrations/versions",
    "tests/conftest.py",
    "web/package.json",
    "web/package-lock.json",
    "web/vercel.json",
    "web/e2e/app.spec.ts",
    "web/public/demo-data/_manifest.json",
    "evals/datasets/causalgate-eval-v1.jsonl",
    "evals/results/latest/results.json",
    "evals/results/latest/report.md",
    "evals/results/load_test/latest.json",
    "scripts/load_test.py",
    "scripts/verify_container_stages.sh",
    "docs/ARCHITECTURE.md",
    "docs/THREAT_MODEL.md",
    "docs/AI_PRD.md",
    "docs/ARCHITECTURE_ADRS.md",
    "docs/GOVERNANCE_MRM.md",
    "docs/FDE_ROLLOUT_ROI.md",
    "docs/DEPLOYMENT.md",
    "docs/TESTING.md",
    "docs/BENCHMARK_REPORT.md",
    "docs/LIMITATIONS.md",
    "docs/INTERVIEW_GUIDE.md",
    "docs/reports/TEST_REPORT.md",
    "docs/reports/SECURITY_REPORT.md",
    "docs/reports/IMPLEMENTATION_COMPLETION_REPORT.md",
    "docs/reports/SCENARIO_ENGINE_DELIVERY_REPORT.md",
    "docs/SCENARIO_ENGINE.md",
    "docs/screenshots",
    "src/causalgate/scenarios/definitions",
    "src/causalgate/db/migrations/versions/0003_scenario_engine.py",
    "web/e2e/scenarios.spec.ts",
    "web/e2e-static/static.spec.ts",
    "scripts/build_local_base_images.sh",
    # 1.2.0 audit deliverables
    "docs/reports/FINAL_360_AUDIT_REPORT.md",
    "docs/DEPLOYMENT_CHECKLIST.md",
    "docs/reports/supply-chain/sbom-python.cdx.json",
    "docs/reports/supply-chain/sbom-web.cdx.json",
    "scripts/verify_release.py",
    "scripts/test_nginx_proxy.sh",
    "scripts/test_container_profiles.sh",
    "scripts/dev.sh",
    "scripts/dev.ps1",
    "deploy/nginx/causalgate-public-demo.conf",
    "k8s/public-demo.yaml",
    "evals/datasets/causalgate-heldout-v1.jsonl",
    "evals/datasets/causalgate-heldout-v1.manifest.json",
    "evals/results/program/latest/program.json",
    "evals/results/program/latest/scorecard.md",
    "evals/results/load_test/trials_latest.json",
    "web/e2e-crossorigin/crossorigin.spec.ts",
    "web/e2e-publicdemo/public-demo.spec.ts",
    # 1.3.0 deliverables
    "docs/GOVBENCH.md",
    "docs/reports/RELEASE_1.3.0_REPORT.md",
    "docs/reports/assurance/README.md",
    "docs/reports/assurance/bandit.json",
    "docs/reports/assurance/schemathesis.txt",
    "docs/reports/supply-chain/image-os-packages.tsv",
    "evals/datasets/causalgate-heldout-v2.jsonl",
    "evals/datasets/causalgate-heldout-v2.manifest.json",
    "evals/results/before_after_1.3.0/summary.json",
    "evals/results/before_after_1.3.0/cases.csv",
    "evals/results/govbench/latest/leaderboard.json",
    "evals/results/govbench/latest/LEADERBOARD.md",
    "evals/results/govbench/latest/leaderboard.html",
    "evals/results/govbench/first_measurement_1.3.0-pre/leaderboard.json",
    "evals/results/govbench/sealed_v1_first_evaluation/README.md",
    "evals/results/govbench/sealed_v2_first_evaluation/README.md",
    "evals/results/govbench/sealed_v3_first_evaluation/README.md",
    "evals/results/govbench/sealed_v3_first_evaluation/variants.meta.json",
    "evals/results/ragas/latest.json",
    "src/causalgate/bench/govbench/runner.py",
    "src/causalgate/db/migrations/versions/0004_sessions_oidc_controls.py",
    "examples/govbench_keyword_guard.py",
    "scripts/govbench_sealed_entry.py",
    "scripts/score_release.py",
    "scripts/build_before_after.py",
    "deploy/nginx/causalgate-distributed.conf",
    "web/e2e/interactive.spec.ts",
    "tests/test_govbench.py",
    # 1.3.1 deliverables (hosting, GitHub)
    "render.yaml",
    "docs/DEPLOY_QUICKSTART.md",
    "docs/reports/RELEASE_1.3.1_REPORT.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "CITATION.cff",
    ".github/workflows/release.yml",
    ".github/workflows/pages.yml",
    ".github/workflows/codeql.yml",
    ".github/workflows/governbench-submission.yml",
    ".github/dependabot.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/pull_request_template.md",
    "src/causalgate/ratelimit.py",
    "tests/test_ratelimit.py",
    "tests/test_govbench_compare.py",
    "scripts/govbench_compare.py",
    "web/scripts/build-pages.sh",
    "web/playwright.pages.config.ts",
    "web/e2e-pages/pages.spec.ts",
    "evals/submissions/README.md",
    "evals/results/govbench/reproductions/1.3.1.json",
    # 1.3.2 deliverables (pre-deployment release candidate)
    "docs/reports/RELEASE_1.3.2_REPORT.md",
    "docs/TROUBLESHOOTING.md",
    "src/causalgate/preflight.py",
    "scripts/release_preflight.py",
    "scripts/preflight.ps1",
    "scripts/preflight.sh",
    "scripts/eval_ssrf_hostforms.py",
    "evals/datasets/ssrf-hostforms-v1.jsonl",
    "evals/results/ssrf-hostforms-v1/1.3.1.json",
    "evals/results/ssrf-hostforms-v1/1.3.2.json",
    "tests/test_preflight.py",
    "tests/test_release_preflight.py",
    "tests/test_ssrf_hostforms.py",
    "tests/test_public_demo_routes.py",
    # 1.4.0 assurance loop
    "docs/ASSURANCE_LOOP.md",
    "docs/reports/RELEASE_1.4.0_REPORT.md",
    "src/causalgate/assurance/service.py",
    "src/causalgate/assurance/receipts.py",
    "src/causalgate/assurance/merkle.py",
    "src/causalgate/assurance/autonomy.py",
    "src/causalgate/assurance/timemachine.py",
    "src/causalgate/assurance/redteam.py",
    "src/causalgate/assurance/demo_traffic.py",
    "src/causalgate/assurance/__init__.py",
    "src/causalgate/bench/govbench/sealed_v3_deflate.json",
    "src/causalgate/api/assurance.py",
    "src/causalgate/db/migrations/versions/0005_assurance_loop.py",
    "tests/test_assurance.py",
    "trivy-secret.yaml",
    "scripts/audit_gate.py",
    "web/src/lib/receipts.ts",
    "web/src/components/Constellation3D.tsx",
    "web/e2e/assurance.spec.ts",
]
FORBIDDEN_PARTS = {".venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist"}
FORBIDDEN_SUFFIXES = {".pyc", ".db", ".db-wal", ".db-shm", ".key", ".pem", ".sqlite"}
FORBIDDEN_NAMES = {".env", ".coverage"}


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def forbidden(rel: str) -> str | None:
    p = PurePosixPath(rel)
    if FORBIDDEN_PARTS.intersection(p.parts):
        return "forbidden directory"
    if p.name in FORBIDDEN_NAMES:
        return "forbidden file"
    if rel == "RELEASE_MANIFEST.json":
        return "generated by this script (committed from an extracted archive?) - git rm --cached it"
    if p.suffix in FORBIDDEN_SUFFIXES and not rel.startswith("web/dist/"):
        return f"forbidden suffix {p.suffix}"
    return None


def provenance(blobs: dict[str, bytes], version: str) -> dict[str, object]:
    """Inputs that identify this build. The ZIP's own SHA-256 lives in <zip>.sha256 (it cannot hash itself)."""

    def h(path: str) -> str | None:
        return sha256_bytes(blobs[path]) if path in blobs else None

    image = None
    try:
        out = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", f"{NAME}:{version}"],
            capture_output=True, text=True, timeout=20, check=False,
        )  # fmt: skip
        image = out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        pass
    program = json.loads(blobs["evals/results/program/latest/program.json"]) if (
        "evals/results/program/latest/program.json" in blobs
    ) else {}  # fmt: skip
    return {
        "build_date": datetime.now(UTC).isoformat(timespec="seconds"),
        "python_lock_sha256": h("requirements.lock"),
        "npm_lock_sha256": h("web/package-lock.json"),
        "pyproject_sha256": h("pyproject.toml"),
        "datasets_sha256": {
            f: h(f)
            for f in (
                "evals/datasets/causalgate-eval-v1.jsonl",
                "evals/datasets/causalgate-heldout-v1.jsonl",
                "evals/datasets/causalgate-heldout-v2.jsonl",
            )
        },
        "govbench_leaderboard_sha256": h("evals/results/govbench/latest/leaderboard.json"),
        "evaluation_program_run_id": program.get("run_id"),
        "docker_image_id": image,
        "docker_image_note": "local build of this commit with substitute base images (Docker Hub unavailable); "
        "rebuild from the official bases in CI for a publishable image",
        "zip_sha256": "see the accompanying .sha256 file (an archive cannot contain its own hash)",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="dist")
    ap.add_argument("--allow-dirty", action="store_true", help="package HEAD even if the working tree has changes")
    args = ap.parse_args()

    dirty = git("status", "--porcelain").strip()
    if dirty and not args.allow_dirty:
        print("working tree has uncommitted changes; commit first (or pass --allow-dirty):\n" + dirty)
        return 2
    commit = git("rev-parse", "HEAD").strip()
    short = commit[:7]
    version = (ROOT / "src/causalgate/__init__.py").read_text().split('__version__ = "')[1].split('"')[0]
    files = sorted(f for f in git("ls-tree", "-r", "--name-only", "HEAD").splitlines() if f)

    problems = [f"{f}: {why}" for f in files if (why := forbidden(f))]
    missing = [r for r in REQUIRED if not any(f == r or f.startswith(r.rstrip("/") + "/") for f in files)]
    if problems or missing:
        print("refusing to package:", *problems, *(f"missing required: {m}" for m in missing), sep="\n  ")
        return 1

    entries: list[dict[str, object]] = []
    blobs: dict[str, bytes] = {}
    for f in files:
        data = subprocess.run(["git", "show", f"HEAD:{f}"], cwd=ROOT, check=True, capture_output=True).stdout
        blobs[f] = data
        entries.append({"path": f, "bytes": len(data), "sha256": sha256_bytes(data)})

    manifest = {
        "provenance": provenance(blobs, version),
        "name": NAME,
        "version": version,
        "git_commit": commit,
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "file_count": len(entries),
        "total_bytes": sum(len(b) for b in blobs.values()),
        "contents": "All files tracked by git at git_commit. Synthetic data only.",
        "excluded_by_construction": [*sorted(FORBIDDEN_PARTS | FORBIDDEN_NAMES), "data/", "web/dist/", "keys"],
        "files": entries,
    }

    out_dir = (ROOT / args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    zip_path = out_dir / f"{NAME}-{version}-{short}.zip"
    prefix = f"{NAME}/"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for f in files:
            mode = int(git("ls-tree", "HEAD", f).split()[0], 8)
            info = zipfile.ZipInfo(prefix + f, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (mode & 0xFFFF) << 16
            z.writestr(info, blobs[f])
        z.writestr(prefix + "RELEASE_MANIFEST.json", json.dumps(manifest, indent=2) + "\n")

    # ---- verification -------------------------------------------------------------------------------------------
    with zipfile.ZipFile(zip_path) as z:
        bad = z.testzip()
        if bad is not None:
            print(f"CRC check failed for {bad}")
            return 1
        names = z.namelist()
        mf = json.loads(z.read(prefix + "RELEASE_MANIFEST.json"))
        listed = {e["path"]: e["sha256"] for e in mf["files"]}
        in_zip = {n[len(prefix) :] for n in names if n != prefix + "RELEASE_MANIFEST.json"}
        if in_zip != set(listed):
            print("archive contents differ from manifest")
            return 1
        for n in in_zip:
            if sha256_bytes(z.read(prefix + n)) != listed[n]:
                print(f"hash mismatch: {n}")
                return 1
        with tempfile.TemporaryDirectory() as tmp:
            z.extractall(tmp)
            root = Path(tmp) / NAME
            extracted = {
                str(p.relative_to(root)).replace("\\", "/")
                for p in root.rglob("*")
                if p.is_file() and p.name != "RELEASE_MANIFEST.json"
            }
            if extracted != set(files):
                print("extracted tree differs from git tree")
                return 1
            mismatched = [f for f in files if sha256_file(root / f) != sha256_bytes(blobs[f])]
            if mismatched:
                print("extracted files differ from git:", mismatched[:5])
                return 1
        # Python's extractall drops mode bits, so check the stored attributes (what `unzip` restores).
        exec_files = [f for f in files if int(git("ls-tree", "HEAD", f).split()[0], 8) & 0o111]
        executable_ok = all((z.getinfo(prefix + f).external_attr >> 16) & 0o111 for f in exec_files)
        if not executable_ok:
            print("executable bits were not stored")
            return 1

    digest = sha256_file(zip_path)
    sha_path = zip_path.with_name(zip_path.name + ".sha256")
    sha_path.write_text(f"{digest}  {zip_path.name}\n")

    top = sorted({f.split("/")[0] for f in files})
    print(f"archive      {zip_path}")
    print(f"sha256       {digest}")
    print(f"size         {zip_path.stat().st_size:,} bytes ({manifest['total_bytes']:,} bytes uncompressed)")
    print(f"commit       {commit}{' (working tree had uncommitted changes)' if dirty else ''}")
    print(f"files        {len(files)} + RELEASE_MANIFEST.json")
    print(f"top level    {', '.join(top)}")
    print(
        f"verified     CRCs, manifest hashes, extracted tree == git tree, required paths present, "
        f"no forbidden paths, executable bits {'kept' if executable_ok else 'NOT kept'}"
    )
    print(f"checksum     {sha_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
