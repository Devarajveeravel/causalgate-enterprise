"""Append-only, HMAC-SHA256 hash-chained audit log with Ed25519-signed checkpoints.

Trust model (also in docs/THREAT_MODEL.md):
* Each record's MAC covers its metadata, the SHA-256 of its (redacted) payload and the previous record's MAC.
  Editing, deleting, inserting or reordering records breaks verification *for anyone who holds the HMAC key*.
* An attacker who obtains the HMAC key can rewrite the whole chain consistently. Signed checkpoints mitigate this:
  the Ed25519 private key can live in a different trust domain (HSM/KMS) and the public key can be published, so
  a rewritten history no longer matches previously exported checkpoint signatures.
* Tail truncation after the last checkpoint, and deletion of checkpoints, are detectable only against checkpoints
  exported off-host: see ``governance/anchors.py`` (``CG_AUDIT_ANCHOR_DIR`` / ``CG_AUDIT_ANCHOR_URL``).
This is tamper-*evident*, not tamper-proof.
"""

from __future__ import annotations

import hashlib
import hmac
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from causalgate.db.models import AuditCheckpoint, AuditRecord
from causalgate.security.canonical import canonical_hash, canonical_json
from causalgate.security.pii import redact_obj

if TYPE_CHECKING:
    from causalgate.db import Database
    from causalgate.security.keys import KeyRing

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, db: Database, keys: KeyRing, checkpoint_interval: int = 200):
        self.db = db
        self.keys = keys
        self.checkpoint_interval = max(1, checkpoint_interval)
        self._lock = threading.Lock()
        self.on_checkpoint: Callable[[dict[str, Any]], Any] | None = None  # e.g. AnchorExporter.export

    # ------------------------------------------------------------------ writing
    def _mac(
        self, seq: int, ts: str, actor: str, action: str, rtype: str, rid: str, phash: str, prev: str, key_id: str
    ) -> str:
        msg = canonical_json(
            {
                "seq": seq,
                "ts": ts,
                "actor": actor,
                "action": action,
                "resource_type": rtype,
                "resource_id": rid,
                "payload_hash": phash,
                "prev_mac": prev,
                "key_id": key_id,
            }
        )
        return hmac.new(self.keys.audit_hmac_key, msg.encode(), hashlib.sha256).hexdigest()

    def append(
        self, actor: str, action: str, resource_type: str, resource_id: str, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        safe_payload = redact_obj(payload or {})
        phash = canonical_hash(safe_payload)
        for attempt in range(5):
            with self._lock:
                try:
                    with self.db.session() as s:
                        head = s.execute(
                            select(AuditRecord.seq, AuditRecord.mac).order_by(AuditRecord.seq.desc()).limit(1)
                        ).first()
                        seq = (head[0] + 1) if head else 1
                        prev = head[1] if head else GENESIS
                        ts = datetime.now(UTC).isoformat(timespec="microseconds")
                        mac = self._mac(
                            seq,
                            ts,
                            actor,
                            action,
                            resource_type,
                            str(resource_id),
                            phash,
                            prev,
                            self.keys.audit_key_id,
                        )
                        rec = AuditRecord(
                            seq=seq,
                            ts=ts,
                            actor=actor,
                            action=action,
                            resource_type=resource_type,
                            resource_id=str(resource_id),
                            payload=safe_payload,
                            payload_hash=phash,
                            prev_mac=prev,
                            mac=mac,
                            key_id=self.keys.audit_key_id,
                        )
                        s.add(rec)
                    if seq % self.checkpoint_interval == 0:
                        self.create_checkpoint()
                    return {"seq": seq, "mac": mac, "ts": ts}
                except IntegrityError:
                    if attempt == 4:
                        raise
        raise RuntimeError("unreachable")  # pragma: no cover

    def create_checkpoint(self) -> dict[str, Any]:
        with self.db.session() as s:
            head = s.execute(
                select(AuditRecord.seq, AuditRecord.mac).order_by(AuditRecord.seq.desc()).limit(1)
            ).first()
            count = s.scalar(select(func.count()).select_from(AuditRecord)) or 0
            seq, head_mac = (head[0], head[1]) if head else (0, GENESIS)
            ts = datetime.now(UTC).isoformat(timespec="microseconds")
            body = self._checkpoint_body(seq, head_mac, count, ts)
            sig = self.keys.checkpoint_private.sign(body).hex()
            cp = AuditCheckpoint(
                seq=seq,
                head_mac=head_mac,
                record_count=count,
                ts=ts,
                signature=sig,
                public_key_id=self.keys.checkpoint_key_id,
                algorithm="Ed25519",
            )
            s.add(cp)
            s.flush()
            result = self._cp_dict(cp)
        if self.on_checkpoint is not None:  # after commit: only durable checkpoints are anchored
            self.on_checkpoint(result)
        return result

    def _checkpoint_body(self, seq: int, head_mac: str, count: int, ts: str) -> bytes:
        return canonical_json(
            {
                "seq": seq,
                "head_mac": head_mac,
                "record_count": count,
                "ts": ts,
                "audit_key_id": self.keys.audit_key_id,
            }
        ).encode()

    @staticmethod
    def _cp_dict(cp: AuditCheckpoint) -> dict[str, Any]:
        return {
            "id": cp.id,
            "seq": cp.seq,
            "head_mac": cp.head_mac,
            "record_count": cp.record_count,
            "ts": cp.ts,
            "signature": cp.signature,
            "public_key_id": cp.public_key_id,
            "algorithm": cp.algorithm,
        }

    # ------------------------------------------------------------------ verification
    def verify(self) -> dict[str, Any]:
        errors: list[dict[str, Any]] = []
        macs: dict[int, str] = {}
        expected_prev = GENESIS
        expected_seq = 1
        checked = 0
        with self.db.session() as s:
            for rec in s.scalars(select(AuditRecord).order_by(AuditRecord.seq)):
                checked += 1
                if rec.seq != expected_seq:
                    errors.append(
                        {
                            "seq": rec.seq,
                            "type": "sequence_gap",
                            "detail": f"expected seq {expected_seq}, found {rec.seq} (records deleted?)",
                        }
                    )
                if rec.key_id != self.keys.audit_key_id:
                    errors.append({"seq": rec.seq, "type": "unknown_key", "detail": f"key id {rec.key_id}"})
                if canonical_hash(rec.payload) != rec.payload_hash:
                    errors.append(
                        {
                            "seq": rec.seq,
                            "type": "payload_modified",
                            "detail": "payload does not match its recorded hash",
                        }
                    )
                if rec.prev_mac != expected_prev:
                    errors.append(
                        {
                            "seq": rec.seq,
                            "type": "chain_break",
                            "detail": "prev_mac does not match the preceding record",
                        }
                    )
                recomputed = self._mac(
                    rec.seq,
                    rec.ts,
                    rec.actor,
                    rec.action,
                    rec.resource_type,
                    rec.resource_id,
                    rec.payload_hash,
                    rec.prev_mac,
                    rec.key_id,
                )
                if not hmac.compare_digest(recomputed, rec.mac):
                    errors.append(
                        {"seq": rec.seq, "type": "mac_mismatch", "detail": "record metadata or hash was modified"}
                    )
                macs[rec.seq] = rec.mac
                expected_prev = rec.mac
                expected_seq = rec.seq + 1
            head_seq = expected_seq - 1
            cps = [self._cp_dict(c) for c in s.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.id))]
        cp_results = []
        for cp in cps:
            sig_ok = self.verify_checkpoint_signature(cp)
            matches = cp["seq"] == 0 or macs.get(cp["seq"]) == cp["head_mac"]
            result = {**cp, "signature_valid": sig_ok, "matches_chain": matches}
            if not sig_ok:
                errors.append(
                    {"seq": cp["seq"], "type": "checkpoint_signature_invalid", "detail": f"checkpoint {cp['id']}"}
                )
            if not matches:
                kind = "tail_truncated" if cp["seq"] > head_seq else "checkpoint_mismatch"
                errors.append(
                    {
                        "seq": cp["seq"],
                        "type": kind,
                        "detail": f"checkpoint {cp['id']} head does not match the current chain",
                    }
                )
            cp_results.append(result)
        return {
            "ok": not errors,
            "records_checked": checked,
            "head_seq": head_seq,
            "head_mac": expected_prev,
            "errors": errors[:200],
            "error_count": len(errors),
            "checkpoints": cp_results,
            "audit_key_id": self.keys.audit_key_id,
            "checkpoint_key_id": self.keys.checkpoint_key_id,
            "verified_at": datetime.now(UTC).isoformat(),
        }

    def verify_checkpoint_signature(self, cp: dict[str, Any]) -> bool:
        body = self._checkpoint_body(cp["seq"], cp["head_mac"], cp["record_count"], cp["ts"])
        try:
            self.keys.checkpoint_public.verify(bytes.fromhex(cp["signature"]), body)
            return True
        except (InvalidSignature, ValueError):
            return False

    def recent(self, limit: int = 50, action: str | None = None) -> list[dict[str, Any]]:
        with self.db.session() as s:
            q = select(AuditRecord).order_by(AuditRecord.seq.desc()).limit(limit)
            if action:
                q = q.where(AuditRecord.action == action)
            return [
                {
                    "seq": r.seq,
                    "ts": r.ts,
                    "actor": r.actor,
                    "action": r.action,
                    "resource_type": r.resource_type,
                    "resource_id": r.resource_id,
                    "payload": r.payload,
                    "mac": r.mac[:16] + "...",
                    "prev_mac": r.prev_mac[:16] + "...",
                }
                for r in s.scalars(q)
            ]
