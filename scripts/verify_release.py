#!/usr/bin/env python3
"""Verify a CausalGate release ZIP: checksum, archive CRCs and the per-file manifest.

usage: python scripts/verify_release.py causalgate-enterprise-<version>-<commit>.zip [--sha256-file FILE]

Checks, all of which must pass (exit code 0):
  1. the ZIP's SHA-256 equals the value in the adjacent ``<zip>.sha256`` file (or --sha256-file);
  2. every member passes its CRC check;
  3. ``RELEASE_MANIFEST.json`` exists, its ``file_count`` and ``total_bytes`` match its file list;
  4. every listed file exists in the archive with exactly the listed size and SHA-256;
  5. the archive contains nothing except the listed files and the manifest itself (the manifest cannot hash itself);
  6. no forbidden paths (environment files, keys, databases, caches, node_modules, build output).

Standard library only, so it can run on a machine that has nothing installed except Python 3.9+.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path, PurePosixPath

FORBIDDEN_PARTS = {".env", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
FORBIDDEN_SUFFIXES = (".pem", ".key", ".sqlite", ".sqlite3", ".db", ".pyc")
FORBIDDEN_PREFIXES = ("data/", "web/dist/", "dist/", "keys/")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("zip", type=Path)
    ap.add_argument("--sha256-file", type=Path)
    args = ap.parse_args()
    failures: list[str] = []

    def check(ok: bool, label: str, detail: str = "") -> None:
        print(f"[{'PASS' if ok else 'FAIL'}] {label}{(': ' + detail) if detail else ''}")
        if not ok:
            failures.append(label)

    zpath: Path = args.zip
    sha_file = args.sha256_file or zpath.with_name(zpath.name + ".sha256")
    actual = sha256_file(zpath)
    if sha_file.exists():
        expected = sha_file.read_text().split()[0].strip().lower()
        check(actual == expected, "ZIP SHA-256 matches checksum file", actual)
    else:
        check(False, "checksum file present", f"{sha_file} not found (actual SHA-256 {actual})")

    with zipfile.ZipFile(zpath) as z:
        bad = z.testzip()
        check(bad is None, "archive CRC test", "all members OK" if bad is None else f"first bad member: {bad}")
        names = [n for n in z.namelist() if not n.endswith("/")]
        roots = {PurePosixPath(n).parts[0] for n in names}
        check(len(roots) == 1, "single top-level directory", ", ".join(sorted(roots)))
        root = sorted(roots)[0]
        mname = f"{root}/RELEASE_MANIFEST.json"
        if mname not in names:
            check(False, "RELEASE_MANIFEST.json present")
            return 1
        manifest = json.loads(z.read(mname))
        files = manifest["files"]
        check(
            manifest.get("file_count") == len(files), "manifest file_count", f"{manifest.get('file_count')} listed"
        )
        total = sum(f["bytes"] for f in files)
        check(manifest.get("total_bytes") == total, "manifest total_bytes", f"{total:,} bytes")
        listed = {f"{root}/{f['path']}" for f in files}
        extra = sorted(set(names) - listed - {mname})
        missing = sorted(listed - set(names))
        check(not extra, "no unlisted files in archive", ", ".join(extra[:5]))
        check(not missing, "every listed file present", ", ".join(missing[:5]))
        mismatched = []
        for f in files:
            name = f"{root}/{f['path']}"
            if name not in names:
                continue
            data = z.read(name)
            if len(data) != f["bytes"] or hashlib.sha256(data).hexdigest() != f["sha256"]:
                mismatched.append(f["path"])
        check(
            not mismatched,
            "per-file size and SHA-256",
            f"{len(files)} files" if not mismatched else ", ".join(mismatched[:5]),
        )
        forbidden = []
        for f in files:
            p = PurePosixPath(f["path"])
            if (
                FORBIDDEN_PARTS & set(p.parts)
                or p.name.endswith(FORBIDDEN_SUFFIXES)
                or f["path"].startswith(FORBIDDEN_PREFIXES)
                or (p.name.startswith(".env") and p.name != ".env.example")
            ):
                forbidden.append(f["path"])
        check(
            not forbidden,
            "no forbidden paths (env files, keys, databases, caches, build output)",
            ", ".join(forbidden[:5]),
        )
        print(
            f"\nversion {manifest.get('version')} · commit {manifest.get('git_commit')} · "
            f"{len(files)} files · {total:,} bytes · created {manifest.get('created_at')}"
        )
    print("RESULT:", "VERIFIED" if not failures else f"FAILED ({len(failures)} checks)")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
