"""CI gate over `pip-audit -f json` output.

Fails on every known vulnerability except the explicitly triaged ones below, and an accepted advisory stops being
accepted as soon as a fixed release exists (then the dependency must be upgraded). Also fails when the report is
missing, unreadable or audited nothing, so a pip-audit crash cannot pass as "no findings".

Usage: pip-audit --skip-editable --progress-spinner off -f json -o audit.json; python scripts/audit_gate.py audit.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# advisory id -> (package, reason). Each entry is triaged in docs/LIMITATIONS.md ("Dependencies") and the release
# report; keep the list short and remove entries when the dependency is upgraded.
ACCEPTED: dict[str, tuple[str, str]] = {
    "GHSA-rr9w-vmjp-9cg9": (
        "pillow",
        "ImageMath crash on a crafted image; Pillow comes only from matplotlib in the optional charts/dev extras "
        "(not in the runtime image) and CausalGate never calls ImageMath or opens untrusted images",
    ),
}


def evaluate(report: dict) -> tuple[list[str], list[str]]:
    """Return (failures, notes)."""
    deps = report.get("dependencies")
    if not isinstance(deps, list) or not any("vulns" in d for d in deps):
        return ["the audit report lists no audited dependencies - did pip-audit run?"], []
    failures: list[str] = []
    notes: list[str] = []
    for dep in deps:
        for vuln in dep.get("vulns", []):
            ids = {vuln.get("id", ""), *vuln.get("aliases", [])}
            name, version, fixes = dep.get("name", "?"), dep.get("version", "?"), vuln.get("fix_versions") or []
            accepted = next((i for i in ids if i in ACCEPTED and ACCEPTED[i][0] == name.lower()), None)
            label = f"{name} {version} {vuln.get('id')}" + (
                f" ({', '.join(sorted(ids - {vuln.get('id')}))})" if len(ids) > 1 else ""
            )
            if accepted is None:
                failures.append(f"{label}: not triaged (fix: {', '.join(fixes) or 'none yet'})")
            elif fixes:
                failures.append(
                    f"{label}: accepted only while unfixed - fixed in {', '.join(fixes)}; upgrade {name}"
                )
            else:
                notes.append(f"{label}: accepted, no fix released - {ACCEPTED[accepted][1]}")
    return failures, notes


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    try:
        report = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(f"FAIL: cannot read the audit report {argv[1]}: {e}")
        return 1
    failures, notes = evaluate(report)
    for n in notes:
        print(f"ACCEPTED: {n}")
    for f in failures:
        print(f"FAIL: {f}")
    audited = sum(1 for d in report.get("dependencies", []) if "vulns" in d)
    print(
        f"{'FAIL' if failures else 'OK'}: {audited} dependencies audited, {len(failures)} failing, {len(notes)} accepted"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
