"""External anchors for the audit chain.

A signed checkpoint stored next to the chain cannot reveal tampering by someone who can also delete or rewrite the
checkpoints. Anchoring copies each checkpoint (seq, head MAC, record count, time, Ed25519 signature, key ids) to a
place that attacker cannot change:

* ``DirectoryAnchorSink`` - one file per anchor, created with ``O_EXCL`` (never overwritten) and made read-only. Point
  ``CG_AUDIT_ANCHOR_DIR`` at storage outside the database's trust domain: an S3 bucket with Object Lock mounted
  read/write-once, a WORM NFS share, a separate host. On the same disk as the database it only helps against an
  attacker who has database access but not file-system access - document which one you have.
* ``HttpAnchorSink`` - POSTs the anchor JSON to ``CG_AUDIT_ANCHOR_URL`` (a SIEM, a transparency log, another team's
  service). Failures are counted and logged, never silently dropped.

``verify_with_anchors`` then checks, for every anchor: its signature against the configured checkpoint public key; that
the chain still contains the anchored record with the anchored MAC (else ``anchored_history_rewritten`` or
``anchored_tail_truncated``); and that the database still holds the checkpoint (else ``anchored_checkpoint_missing``).

What stays undetectable, by design: records appended *after the newest anchor* can still be truncated or rewritten by
someone holding the HMAC key. ``CG_AUDIT_ANCHOR_INTERVAL_S`` bounds that window in time. Anchors are tamper-evidence,
not tamper-proofing.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from causalgate.security.canonical import canonical_json

if TYPE_CHECKING:
    from causalgate.governance.audit import AuditLog

log = logging.getLogger(__name__)
FORMAT = "causalgate.audit-anchor/v1"


def public_key_hex(audit: AuditLog) -> str:
    return audit.keys.checkpoint_public.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def build_anchor(audit: AuditLog, checkpoint: dict[str, Any], environment: str) -> dict[str, Any]:
    return {
        "format": FORMAT,
        "environment": environment,
        "checkpoint": {k: checkpoint[k] for k in ("id", "seq", "head_mac", "record_count", "ts", "signature")},
        "audit_key_id": audit.keys.audit_key_id,
        "checkpoint_key_id": audit.keys.checkpoint_key_id,
        "checkpoint_public_key": public_key_hex(audit),
        "algorithm": "Ed25519",
        "anchored_at": datetime.now(UTC).isoformat(),
    }


class DirectoryAnchorSink:
    def __init__(self, root: Path):
        self.root = Path(root)

    def write(self, anchor: dict[str, Any]) -> str:
        self.root.mkdir(parents=True, exist_ok=True)
        cp = anchor["checkpoint"]
        name = f"anchor-{anchor['environment']}-{cp['seq']:012d}-{cp['id']:08d}-{cp['signature'][:16]}.json"
        path = self.root / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)  # never overwrite an existing anchor
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(anchor, indent=2, sort_keys=True))
        return str(path)

    def load(self, environment: str | None = None) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.root.is_dir():
            return out
        for p in sorted(self.root.glob("anchor-*.json")):
            try:
                a = json.loads(p.read_text())
            except (OSError, json.JSONDecodeError):
                out.append({"format": "unreadable", "file": p.name})
                continue
            if environment is None or a.get("environment") == environment:
                out.append(a | {"file": p.name})
        return out


class HttpAnchorSink:
    def __init__(self, url: str):
        self.url = url

    def write(self, anchor: dict[str, Any]) -> str:
        import httpx

        r = httpx.post(self.url, json=anchor, timeout=10.0)
        r.raise_for_status()
        return f"{self.url} -> {r.status_code}"


class AnchorExporter:
    """Called after every checkpoint. Export failures are counted and surfaced by ``status()``, never hidden."""

    def __init__(self, audit: AuditLog, environment: str, directory: Path | None, url: str | None):
        self.audit = audit
        self.environment = environment
        self.directory = DirectoryAnchorSink(directory) if directory else None
        self.http = HttpAnchorSink(url) if url else None
        self.exported = 0
        self.http_exported = 0
        self.failures: list[dict[str, Any]] = []
        self.last_seq = 0
        if self.directory is not None:  # resume after a restart without re-anchoring an unchanged head
            seqs = [
                a["checkpoint"]["seq"]
                for a in self.directory.load(environment)
                if isinstance(a.get("checkpoint"), dict)
            ]
            self.last_seq = max(seqs, default=0)

    @property
    def enabled(self) -> bool:
        return self.directory is not None or self.http is not None

    def export(self, checkpoint: dict[str, Any]) -> dict[str, Any]:
        anchor = build_anchor(self.audit, checkpoint, self.environment)
        written: list[str] = []
        if self.directory is not None:
            if self._write(self.directory, anchor, written):
                self.exported += 1
                self.last_seq = max(self.last_seq, int(checkpoint["seq"]))
        if self.http is not None:  # off the append path: a slow receiver must not stall audit writes
            threading.Thread(target=self._write, args=(self.http, anchor, written), daemon=True).start()
        return {"anchor": anchor, "written": written}

    def _write(self, sink: Any, anchor: dict[str, Any], written: list[str]) -> bool:
        try:
            written.append(sink.write(anchor))
            if isinstance(sink, HttpAnchorSink):
                self.http_exported += 1
            return True
        except Exception as exc:  # recorded and reported; the checkpoint itself is already stored
            log.exception("audit anchor export failed")
            self.failures.append(
                {"seq": anchor["checkpoint"]["seq"], "sink": type(sink).__name__, "error": type(exc).__name__}
            )
            self.failures = self.failures[-50:]
            return False

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "directory": str(self.directory.root) if self.directory else None,
            "http": bool(self.http),
            "exported": self.exported,
            "http_exported": self.http_exported,
            "last_anchored_seq": self.last_seq,
            "recent_failures": self.failures[-10:],
        }


def verify_with_anchors(audit: AuditLog, anchors: list[dict[str, Any]]) -> dict[str, Any]:
    """Check the current chain and checkpoints against externally held anchors."""
    from sqlalchemy import select

    from causalgate.db.models import AuditCheckpoint, AuditRecord

    errors: list[dict[str, Any]] = []
    expected_pub = public_key_hex(audit)
    with audit.db.session() as s:
        head = s.execute(select(AuditRecord.seq).order_by(AuditRecord.seq.desc()).limit(1)).scalar() or 0
        db_cps = {(c.seq, c.head_mac, c.ts) for c in s.scalars(select(AuditCheckpoint))}
        valid: list[dict[str, Any]] = []
        for a in anchors:
            name = a.get("file", "?")
            cp = a.get("checkpoint") if isinstance(a.get("checkpoint"), dict) else None
            if a.get("format") != FORMAT or cp is None:
                errors.append({"anchor": name, "type": "anchor_unreadable", "detail": "not a CausalGate anchor"})
                continue
            if a.get("checkpoint_public_key") != expected_pub:
                errors.append(
                    {"anchor": name, "type": "anchor_key_mismatch", "detail": "different checkpoint key"}
                )
                continue
            body = canonical_json(
                {
                    "seq": cp["seq"],
                    "head_mac": cp["head_mac"],
                    "record_count": cp["record_count"],
                    "ts": cp["ts"],
                    "audit_key_id": a.get("audit_key_id"),
                }
            ).encode()
            try:
                audit.keys.checkpoint_public.verify(bytes.fromhex(cp["signature"]), body)
            except (InvalidSignature, ValueError):
                errors.append(
                    {"anchor": name, "type": "anchor_signature_invalid", "detail": "forged or corrupted"}
                )
                continue
            valid.append(a)
            seq = int(cp["seq"])
            if seq == 0:
                continue
            mac = s.execute(select(AuditRecord.mac).where(AuditRecord.seq == seq)).scalar()
            if mac is None:
                kind = "anchored_tail_truncated" if seq > head else "anchored_record_deleted"
                errors.append({"seq": seq, "anchor": name, "type": kind, "detail": "anchored record is missing"})
            elif mac != cp["head_mac"]:
                errors.append(
                    {"seq": seq, "anchor": name, "type": "anchored_history_rewritten", "detail": "MAC differs"}
                )
            if (seq, cp["head_mac"], cp["ts"]) not in db_cps:
                errors.append(
                    {"seq": seq, "anchor": name, "type": "anchored_checkpoint_missing", "detail": "deleted in DB"}
                )
    last = max((int(a["checkpoint"]["seq"]) for a in valid), default=0)
    return {
        "ok": not errors,
        "anchors_checked": len(anchors),
        "anchors_valid": len(valid),
        "last_anchored_seq": last,
        "unanchored_records": max(0, head - last),
        "errors": errors[:200],
        "error_count": len(errors),
        "note": "Records after the newest anchor are covered only by the in-database chain and checkpoints.",
    }
