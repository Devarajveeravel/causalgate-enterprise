"""scripts/release_preflight.py fails closed on version drift, dirty trees, forbidden files and bad archives (F-06)."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("release_preflight", ROOT / "scripts" / "release_preflight.py")
assert _spec and _spec.loader
rp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rp)

VERSION_FILES = [
    "pyproject.toml", "src/causalgate/__init__.py", "web/package.json", "web/package-lock.json", "Dockerfile",
    "CITATION.cff", "docker-compose.yml", "k8s/causalgate.yaml", "k8s/public-demo.yaml", "Makefile",
    "scripts/test_container_profiles.sh",
]  # fmt: skip


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=cwd, check=True,
                   capture_output=True)  # fmt: skip


def _repo(tmp: Path) -> Path:
    root = tmp / "repo"
    for rel in VERSION_FILES:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, root / rel)
    version = rp.declared_versions(ROOT)["pyproject.toml"]
    (root / "docs/reports").mkdir(parents=True)
    (root / f"docs/reports/RELEASE_{version}_REPORT.md").write_text("report\n")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")
    return root


def _failed(results) -> list[str]:
    return [msg for ok, msg in results if not ok]


def test_this_repository_declares_one_version_everywhere() -> None:
    versions = rp.declared_versions(ROOT)
    assert len(versions) >= 14 and None not in versions.values(), versions
    assert len(set(versions.values())) == 1, versions


def test_version_drift_is_refused(tmp_path) -> None:
    root = _repo(tmp_path)
    assert not [m for m in _failed(rp.check(root)) if "version mismatch" in m]
    p = root / "k8s/public-demo.yaml"
    p.write_text(p.read_text().replace(":" + rp.declared_versions(root)["pyproject.toml"], ":9.9.9"))
    _git(root, "commit", "-qam", "drift")
    assert any("version mismatch" in m and "k8s/public-demo.yaml" in m for m in _failed(rp.check(root)))


def test_dirty_tree_forbidden_file_and_missing_report_are_refused(tmp_path) -> None:
    root = _repo(tmp_path)
    (root / "notes.txt").write_text("uncommitted\n")
    assert any("uncommitted changes" in m for m in _failed(rp.check(root)))
    assert not any("uncommitted" in m for m in _failed(rp.check(root, allow_dirty=True)))
    (root / ".env").write_text("CG_SESSION_SECRET=real\n")
    _git(root, "add", "-f", ".env")
    _git(root, "commit", "-qm", "oops")
    assert any("forbidden tracked files" in m and ".env" in m for m in _failed(rp.check(root, allow_dirty=True)))
    version = rp.declared_versions(root)["pyproject.toml"]
    (root / f"docs/reports/RELEASE_{version}_REPORT.md").unlink()
    assert any("missing release report" in m for m in _failed(rp.check(root, allow_dirty=True)))


def test_archive_checks_catch_a_wrong_sidecar_and_a_foreign_commit(tmp_path) -> None:
    z = tmp_path / "causalgate-enterprise-1.0.0-abc1234.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr(
            "causalgate-enterprise/RELEASE_MANIFEST.json", '{"version": "1.0.0", "git_commit": "abc1234ff"}'
        )
    (tmp_path / (z.name + ".sha256")).write_text("0" * 64 + "  " + z.name + "\n")
    msgs = _failed(rp.check_archive(z, "1.0.1", "def5678"))
    assert any("checksum sidecar mismatch" in m for m in msgs)
    assert any("archive version 1.0.0" in m for m in msgs)
    assert any("!= HEAD" in m for m in msgs)
    assert any("verify_release.py failed" in m for m in msgs)
    assert rp.check_archive(tmp_path / "missing.zip", "1.0.0", "x") == [
        (False, f"archive {tmp_path / 'missing.zip'} not found")
    ]
