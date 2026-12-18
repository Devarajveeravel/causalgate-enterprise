"""Versioned registries for prompts, model routing and tool permissions, deployed per environment."""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select

from causalgate.db.models import Deployment, RegistryVersion
from causalgate.security.canonical import canonical_hash

if TYPE_CHECKING:
    from causalgate.db import Database
    from causalgate.governance.audit import AuditLog

KINDS = ("prompt", "routing", "tool_permission")
ENVIRONMENTS = ("development", "staging", "production")


class RegistryError(ValueError):
    pass


def diff_paths(a: Any, b: Any, prefix: str = "") -> list[dict[str, Any]]:
    """Structural diff returning changed JSON paths with old/new values."""
    out: list[dict[str, Any]] = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            p = f"{prefix}.{k}" if prefix else str(k)
            if k not in a:
                out.append({"path": p, "change": "added", "new": b[k]})
            elif k not in b:
                out.append({"path": p, "change": "removed", "old": a[k]})
            else:
                out.extend(diff_paths(a[k], b[k], p))
    elif a != b:
        out.append({"path": prefix or "$", "change": "modified", "old": a, "new": b})
    return out


class RegistryService:
    def __init__(self, db: Database, audit: AuditLog):
        self.db = db
        self.audit = audit
        self._cache: dict[tuple[str, str, str], tuple[int, dict[str, Any]]] = {}
        self._lock = threading.Lock()

    def create_version(self, kind: str, name: str, content: dict[str, Any], actor: str, note: str = "") -> int:
        if kind not in KINDS:
            raise RegistryError(f"unknown registry kind {kind!r}")
        with self.db.session() as s:
            current = (
                s.scalar(
                    select(func.max(RegistryVersion.version)).where(
                        RegistryVersion.kind == kind, RegistryVersion.name == name
                    )
                )
                or 0
            )
            version = current + 1
            s.add(
                RegistryVersion(
                    kind=kind,
                    name=name,
                    version=version,
                    content=content,
                    content_hash=canonical_hash(content),
                    change_note=note,
                    created_by=actor,
                )
            )
        self.audit.append(
            actor,
            "registry.version_created",
            kind,
            f"{name}@{version}",
            {"content_hash": canonical_hash(content), "note": note},
        )
        return version

    def get_version(self, kind: str, name: str, version: int) -> dict[str, Any]:
        with self.db.session() as s:
            rv = s.scalar(
                select(RegistryVersion).where(
                    RegistryVersion.kind == kind, RegistryVersion.name == name, RegistryVersion.version == version
                )
            )
            if rv is None:
                raise RegistryError(f"{kind}/{name}@{version} not found")
            return dict(rv.content)

    def latest_version(self, kind: str, name: str) -> int | None:
        with self.db.session() as s:
            return s.scalar(
                select(func.max(RegistryVersion.version)).where(
                    RegistryVersion.kind == kind, RegistryVersion.name == name
                )
            )

    def deploy(self, kind: str, name: str, environment: str, version: int, actor: str, reason: str = "") -> None:
        if environment not in ENVIRONMENTS:
            raise RegistryError(f"unknown environment {environment!r}")
        self.get_version(kind, name, version)  # existence check
        with self.db.session() as s:
            dep = s.scalar(
                select(Deployment).where(
                    Deployment.kind == kind, Deployment.name == name, Deployment.environment == environment
                )
            )
            previous = dep.version if dep else None
            if dep is None:
                s.add(
                    Deployment(kind=kind, name=name, environment=environment, version=version, deployed_by=actor)
                )
            else:
                dep.version = version
                dep.deployed_by = actor
        with self._lock:
            self._cache.pop((kind, name, environment), None)
        self.audit.append(
            actor,
            "registry.deployed",
            kind,
            f"{name}@{version}",
            {"environment": environment, "previous_version": previous, "reason": reason},
        )

    def active(self, kind: str, name: str, environment: str) -> tuple[int, dict[str, Any]]:
        key = (kind, name, environment)
        with self._lock:
            hit = self._cache.get(key)
        if hit is not None:
            return hit
        with self.db.session() as s:
            dep = s.scalar(
                select(Deployment).where(
                    Deployment.kind == kind, Deployment.name == name, Deployment.environment == environment
                )
            )
            if dep is None:
                raise RegistryError(f"no deployment of {kind}/{name} in {environment}")
            rv = s.scalar(
                select(RegistryVersion).where(
                    RegistryVersion.kind == kind,
                    RegistryVersion.name == name,
                    RegistryVersion.version == dep.version,
                )
            )
            if rv is None:
                raise RuntimeError("invariant violated: rv is None")
            result = (rv.version, dict(rv.content))
        with self._lock:
            self._cache[key] = result
        return result

    def history(self, kind: str, name: str) -> dict[str, Any]:
        with self.db.session() as s:
            versions = s.scalars(
                select(RegistryVersion)
                .where(RegistryVersion.kind == kind, RegistryVersion.name == name)
                .order_by(RegistryVersion.version.desc())
            ).all()
            deps = s.scalars(select(Deployment).where(Deployment.kind == kind, Deployment.name == name)).all()
            return {
                "kind": kind,
                "name": name,
                "deployments": {d.environment: d.version for d in deps},
                "versions": [
                    {
                        "version": v.version,
                        "content": v.content,
                        "content_hash": v.content_hash,
                        "change_note": v.change_note,
                        "created_by": v.created_by,
                        "created_at": v.created_at.isoformat(),
                    }
                    for v in versions
                ],
            }

    def catalog(self) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.execute(
                select(RegistryVersion.kind, RegistryVersion.name, func.max(RegistryVersion.version)).group_by(
                    RegistryVersion.kind, RegistryVersion.name
                )
            ).all()
            deps = s.scalars(select(Deployment)).all()
        dep_map: dict[tuple[str, str], dict[str, int]] = {}
        for d in deps:
            dep_map.setdefault((d.kind, d.name), {})[d.environment] = d.version
        return [
            {"kind": k, "name": n, "latest_version": v, "deployments": dep_map.get((k, n), {})} for k, n, v in rows
        ]
