"""Release preflight: refuse to release unless the tree, the versions and (optionally) the archive are consistent.

usage: python scripts/release_preflight.py [--archive ZIP] [--allow-dirty] [--root DIR]

Fails closed (exit 1) on: a version that differs anywhere it is declared (Python package, CLI/API version, frontend
package and lockfile, Docker image label, compose, Kubernetes, Makefile, container test default, CITATION.cff); a
dirty or uncommitted tree; a missing required file or release report; a tracked file that must never be released
(env files, keys, databases, caches, build output); and, with ``--archive``, an archive whose checksum sidecar,
manifest, commit or version does not match. Uses only the standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read(root: Path, rel: str) -> str:
    p = root / rel
    return p.read_text(encoding="utf-8") if p.is_file() else ""


def declared_versions(root: Path) -> dict[str, str | None]:
    """Every place that states the release version -> the version it states (None when not found)."""
    out: dict[str, str | None] = {}

    def grab(label: str, rel: str, pattern: str, all_matches: bool = False) -> None:
        found = re.findall(pattern, _read(root, rel), flags=re.M)
        if all_matches and found:
            for i, v in enumerate(found):
                out[f"{label}#{i + 1}" if len(found) > 1 else label] = v
        else:
            out[label] = found[0] if found else None

    try:
        out["pyproject.toml"] = tomllib.loads(_read(root, "pyproject.toml"))["project"]["version"]
    except (tomllib.TOMLDecodeError, KeyError):
        out["pyproject.toml"] = None
    grab("src/causalgate/__init__.py", "src/causalgate/__init__.py", r'^__version__ = "([^"]+)"')
    try:
        out["web/package.json"] = json.loads(_read(root, "web/package.json"))["version"]
        lock = json.loads(_read(root, "web/package-lock.json"))
        out["web/package-lock.json"] = lock["version"]
        out["web/package-lock.json (root package)"] = lock["packages"][""]["version"]
    except (json.JSONDecodeError, KeyError):
        out.setdefault("web/package.json", None)
        out.setdefault("web/package-lock.json", None)
    grab("Dockerfile ARG CG_VERSION", "Dockerfile", r"^ARG CG_VERSION=(\S+)")
    grab("CITATION.cff", "CITATION.cff", r"^version: (\S+)")
    grab("docker-compose.yml", "docker-compose.yml", r"image: causalgate-enterprise:(\S+)", all_matches=True)
    grab("k8s/causalgate.yaml", "k8s/causalgate.yaml", r"image: \S*causalgate-enterprise:(\S+)", all_matches=True)
    grab(
        "k8s/public-demo.yaml", "k8s/public-demo.yaml", r"image: \S*causalgate-enterprise:(\S+)", all_matches=True
    )
    grab("Makefile", "Makefile", r"causalgate-enterprise:(\d+\.\d+\.\d+)", all_matches=True)
    grab(
        "scripts/test_container_profiles.sh",
        "scripts/test_container_profiles.sh",
        r"IMG=\$\{1:-causalgate-enterprise:([^}]+)\}",
    )
    return out


def _git(root: Path, *args: str) -> str:
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=False)
    return r.stdout if r.returncode == 0 else ""


def check(root: Path, archive: Path | None = None, allow_dirty: bool = False) -> list[tuple[bool, str]]:
    results: list[tuple[bool, str]] = []
    versions = declared_versions(root)
    expected = versions.get("pyproject.toml")
    wrong = {k: v for k, v in versions.items() if v != expected}
    results.append((expected is not None and not wrong,
                    f"version {expected} declared consistently in {len(versions)} places"
                    if not wrong else f"version mismatch (pyproject.toml says {expected}): {wrong}"))  # fmt: skip

    head = _git(root, "rev-parse", "HEAD").strip()
    results.append(
        (bool(head), f"committed tree, HEAD {head[:12]}" if head else "not a git repository / no commit")
    )
    dirty = [line for line in _git(root, "status", "--porcelain").splitlines() if line.strip()]
    if allow_dirty:
        results.append((True, f"dirty-tree check skipped (--allow-dirty); {len(dirty)} uncommitted change(s)"))
    else:
        results.append((not dirty, "working tree clean" if not dirty else f"uncommitted changes: {dirty[:5]}"))

    pkg = _load("package_release")
    tracked = _git(root, "ls-files").split("\n")
    tracked = [t for t in tracked if t]
    missing = [r for r in pkg.REQUIRED if not any(f == r or f.startswith(r.rstrip("/") + "/") for f in tracked)]
    results.append(
        (not missing, "all required files tracked" if not missing else f"missing required files: {missing}")
    )
    report = f"docs/reports/RELEASE_{expected}_REPORT.md"
    results.append(((root / report).is_file(), f"release report {report} present"
                    if (root / report).is_file() else f"missing release report {report}"))  # fmt: skip
    bad = [(t, why) for t in tracked if (why := pkg.forbidden(t))]
    results.append((not bad, "no forbidden tracked files" if not bad else f"forbidden tracked files: {bad[:5]}"))

    if archive is not None:
        results.extend(check_archive(archive, expected, head))
    return results


def check_archive(archive: Path, version: str | None, head: str) -> list[tuple[bool, str]]:
    out: list[tuple[bool, str]] = []
    if not archive.is_file():
        return [(False, f"archive {archive} not found")]
    sidecar = archive.with_name(archive.name + ".sha256")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if sidecar.is_file():
        parts = sidecar.read_text(encoding="utf-8").split()
        ok = len(parts) >= 1 and parts[0] == digest and (len(parts) < 2 or parts[-1].lstrip("*") == archive.name)
        out.append(
            (ok, f"checksum sidecar matches ({digest[:16]}...)" if ok else f"checksum sidecar mismatch: {parts}")
        )
    else:
        out.append((False, f"no checksum sidecar {sidecar.name} next to the archive"))
    try:
        with zipfile.ZipFile(archive) as z:
            bad_member = z.testzip()
            out.append(
                (bad_member is None, "ZIP CRCs ok" if bad_member is None else f"corrupt member {bad_member}")
            )
            names = [n for n in z.namelist() if n.endswith("/RELEASE_MANIFEST.json")]
            manifest = json.loads(z.read(names[0])) if names else {}
    except zipfile.BadZipFile as e:
        return [*out, (False, f"not a ZIP archive: {e}")]
    out.append((bool(manifest), "manifest present" if manifest else "RELEASE_MANIFEST.json missing"))
    if manifest:
        mv, mc = manifest.get("version"), str(manifest.get("git_commit", ""))
        out.append(
            (mv == version, f"archive version {mv}" + ("" if mv == version else f" != tree version {version}"))
        )
        out.append((bool(head) and mc == head, f"archive commit {mc[:12]}" + ("" if mc == head else " != HEAD")))
        out.append((f"-{version}-" in archive.name and mc[:7] in archive.name,
                    f"archive name {archive.name} carries version and commit"))  # fmt: skip
    r = subprocess.run([sys.executable, str(HERE / "verify_release.py"), str(archive)], capture_output=True, text=True,
                       check=False)  # fmt: skip
    out.append((r.returncode == 0, "verify_release.py: VERIFIED" if r.returncode == 0
                else f"verify_release.py failed (exit {r.returncode}): {r.stdout.strip().splitlines()[-1:]}"))  # fmt: skip
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--archive", type=Path)
    ap.add_argument("--allow-dirty", action="store_true")
    ap.add_argument("--root", type=Path, default=HERE.parent)
    args = ap.parse_args(argv)
    results = check(args.root.resolve(), args.archive, args.allow_dirty)
    for ok, msg in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {msg}")
    failed = sum(not ok for ok, _ in results)
    print(f"RESULT: {'READY TO RELEASE' if not failed else f'NOT READY ({failed} failed)'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
