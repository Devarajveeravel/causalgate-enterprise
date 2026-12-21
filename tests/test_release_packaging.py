"""scripts/package_release.py path rules: what may never enter a release archive."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("package_release", ROOT / "scripts" / "package_release.py")
assert _spec and _spec.loader
pr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pr)


def test_generated_manifest_committed_from_an_archive_is_refused() -> None:
    # publishing from an extracted archive must not lead to two RELEASE_MANIFEST.json entries in the next archive
    assert pr.forbidden("RELEASE_MANIFEST.json")
    assert "RELEASE_MANIFEST.json" in (ROOT / ".gitignore").read_text().splitlines()


def test_secrets_databases_and_build_output_are_refused() -> None:
    for rel in (
        ".env",
        "web/.env",
        "data/keys/session.key",
        "keys/checkpoint.pem",
        "cg.db",
        ".venv/x.py",
        "web/dist/a.js",
    ):
        assert pr.forbidden(rel), rel
    for rel in ("README.md", ".env.example", "docs/reports/RELEASE_1.3.1_REPORT.md", "src/causalgate/app.py"):
        assert pr.forbidden(rel) is None, rel


def test_every_required_path_is_tracked() -> None:
    import subprocess

    tracked = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=False
    ).stdout.split()
    if not tracked:  # running from an extracted archive without git metadata
        tracked = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file()]
    missing = [r for r in pr.REQUIRED if not any(f == r or f.startswith(r.rstrip("/") + "/") for f in tracked)]
    assert missing == []
