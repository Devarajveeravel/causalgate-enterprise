"""Silo tenant provisioning: one isolated CausalGate deployment per tenant.

CausalGate is not a multi-tenant SaaS: one deployment serves one organisation. For a provider that serves several
organisations, the supported model is *silo* isolation - a separate deployment per tenant with its own namespace,
database, data volume, keys, audit chain and anchors. ``causalgate tenant provision`` generates that bundle:

* fresh random secrets (audit HMAC key, session secret, metrics token, database password) and an Ed25519 checkpoint
  key, written to ``secrets/`` with 0600 permissions - never into manifests;
* a Kubernetes manifest derived from ``k8s/causalgate.yaml`` with the tenant's namespace, host name and labels, plus
  a NetworkPolicy that refuses traffic from other tenant namespaces;
* ``kubectl`` commands that create the Secrets from the generated files, a compose ``.env`` for single-host use, and
  ``tenant.json`` with only public material (key fingerprints, checkpoint public key).

Nothing is applied to a cluster; the operator reviews and applies the bundle. Isolation between tenants comes from
separate deployments, not from row-level filtering inside one deployment.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NAME = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")


def _secret_file(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _fp(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:12]


def provision(tenant: str, out_dir: Path, domain: str, base_manifest: Path) -> dict[str, Any]:
    if not NAME.fullmatch(tenant):
        raise ValueError("tenant name: 3-32 chars, lower-case letters, digits and '-', starting with a letter")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        raise ValueError("domain must be a DNS name such as tenants.example.com")
    if not base_manifest.is_file():
        raise FileNotFoundError(f"base manifest {base_manifest} not found (run from the repository root)")
    root = out_dir / tenant
    root.mkdir(parents=True, exist_ok=False)  # never overwrite an existing tenant bundle
    sec = root / "secrets"
    sec.mkdir(mode=0o700)
    audit, session = secrets.token_urlsafe(48).encode(), secrets.token_urlsafe(48).encode()
    metrics, db_password = secrets.token_urlsafe(32).encode(), secrets.token_urlsafe(32).encode()
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    for name, data in (("audit_hmac.key", audit), ("session.key", session), ("metrics.token", metrics),
                       ("db_password", db_password), ("checkpoint_ed25519.pem", pem)):  # fmt: skip
        _secret_file(sec / name, data)

    ns, host = f"cg-{tenant}", f"{tenant}.{domain}"
    text = base_manifest.read_text()
    text = text.replace("causalgate.example.com", host).replace("namespace: causalgate\n", f"namespace: {ns}\n")
    docs = [d for d in yaml.safe_load_all(text) if d]
    for d in docs:
        meta = d.setdefault("metadata", {})
        if d.get("kind") == "Namespace":
            meta["name"] = ns
        meta.setdefault("labels", {})["causalgate.io/tenant"] = tenant
        if d.get("kind") == "ConfigMap":
            d["data"]["CG_OTEL_SERVICE_NAME"] = f"causalgate-{tenant}"
        if d.get("kind") == "Deployment":
            container = d["spec"]["template"]["spec"]["containers"][0]
            container.setdefault("env", []).extend(
                [
                    {"name": "CG_DATABASE_URL", "valueFrom": {"secretKeyRef": {"name": "causalgate-db", "key": "url"}}},
                    {"name": "CG_METRICS_TOKEN",
                     "valueFrom": {"secretKeyRef": {"name": "causalgate-metrics", "key": "token"}}},
                ]
            )  # fmt: skip
    docs.append(
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "deny-other-tenants", "namespace": ns, "labels": {"causalgate.io/tenant": tenant}},
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"podSelector": {}}]}, {"from": [{"namespaceSelector": {"matchLabels": {
                    "kubernetes.io/metadata.name": "ingress-nginx"}}}]}],
            },
        }
    )  # fmt: skip
    (root / "k8s").mkdir()
    header = (
        f"# CausalGate silo tenant '{tenant}' (namespace {ns}, host {host}).\n"
        "# Generated by `causalgate tenant provision`. Contains NO secrets: create them with ../create-secrets.sh.\n"
        "# Review before applying; not applied to a cluster by the generator.\n"
    )
    (root / "k8s" / "tenant.yaml").write_text(header + yaml.safe_dump_all(docs, sort_keys=False))
    db = f"postgresql+psycopg://causalgate_{tenant.replace('-', '_')}:<db_password>@postgres:5432/causalgate_{tenant.replace('-', '_')}"
    script = f"""#!/bin/sh
# Creates this tenant's Kubernetes Secrets from the generated files (run once, then move secrets/ into your vault).
# PostgreSQL egress: also apply an edited copy of k8s/networkpolicy-egress-optional.yaml in namespace {ns}.
set -eu
cd "$(dirname "$0")"
kubectl create namespace {ns} --dry-run=client -o yaml | kubectl apply -f -
kubectl -n {ns} create secret generic causalgate-audit-hmac --from-file=hmac.key=secrets/audit_hmac.key
kubectl -n {ns} create secret generic causalgate-checkpoint-key --from-file=ed25519.pem=secrets/checkpoint_ed25519.pem
kubectl -n {ns} create secret generic causalgate-session --from-file=secret=secrets/session.key
kubectl -n {ns} create secret generic causalgate-metrics --from-file=token=secrets/metrics.token
kubectl -n {ns} create secret generic causalgate-db --from-literal=url="$(sed "s#<db_password>#$(cat secrets/db_password)#" db_url.template)"
"""
    (root / "db_url.template").write_text(db + "\n")
    (root / "create-secrets.sh").write_text(script)
    os.chmod(root / "create-secrets.sh", 0o700)
    (root / "compose.env").write_text(
        f"COMPOSE_PROJECT_NAME=causalgate-{tenant}\nCG_ENV=production\nCG_DATA_DIR=/data\n"
        "CG_AUDIT_HMAC_KEY_FILE=/run/secrets/audit_hmac.key\n"
        "CG_CHECKPOINT_PRIVATE_KEY_FILE=/run/secrets/checkpoint_ed25519.pem\n"
        f'CG_CORS_ORIGINS=["https://{host}"]\nCG_MCP_ALLOWED_ORIGINS=["https://{host}"]\n'
        f'CG_MCP_ALLOWED_HOSTS=["{host}"]\nCG_OTEL_SERVICE_NAME=causalgate-{tenant}\n'
        "# CG_SESSION_SECRET and CG_METRICS_TOKEN: inject from secrets/ at deploy time (never commit them here).\n"
    )
    meta = {
        "tenant": tenant,
        "namespace": ns,
        "host": host,
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "isolation": "silo: separate deployment, namespace, database, data volume, keys, audit chain and anchors",
        "audit_key_id": _fp(audit),
        "session_key_id": _fp(session),
        "checkpoint_key_id": _fp(pub_raw),
        "checkpoint_public_key_pem": pub_pem.decode(),
    }
    (root / "tenant.json").write_text(json.dumps(meta, indent=2) + "\n")
    return meta | {"path": str(root)}
