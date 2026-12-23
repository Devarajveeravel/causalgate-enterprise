"""Deployment preflight: judge a configuration against a deployment profile before anything is started or deployed.

``causalgate preflight --profile public-demo`` reads the same ``CG_*`` settings and environment the server would read
and reports FAIL (do not deploy), WARN (deploy only if you understand why) and NOTE (expected behaviour worth knowing).
It never contacts a network or starts the server. Profiles follow docs/LIMITATIONS.md: ``static`` (A), ``public-demo``
(B) and ``private-operator`` (C); multi-tenant SaaS (D) is not a supported profile.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from causalgate.config import Settings

Level = Literal["FAIL", "WARN", "NOTE", "PASS"]
PROFILES = ("static", "public-demo", "private-operator")
_SECRETISH = re.compile(r"(?i)(secret|token|password|passwd|api[_-]?key|private)")


@dataclass(frozen=True)
class Check:
    level: Level
    id: str
    message: str
    fix: str = ""


def _secret_len(v: object) -> int:
    if v is None:
        return 0
    get = getattr(v, "get_secret_value", None)
    return len((get() if get else str(v)).encode())


def _secret_val(v: object) -> str:
    get = getattr(v, "get_secret_value", None)
    return get() if get else str(v or "")


def _ephemeral(s: Settings, env: Mapping[str, str]) -> bool:
    data = str(Path(s.data_dir).resolve()) if s.data_dir else ""
    volatile = ("/tmp", "/dev/shm", "/var/tmp")  # noqa: S108  # nosec B108 - compared against, nothing is created
    return bool(env.get("RENDER")) or data.startswith(volatile)


def _workers(env: Mapping[str, str]) -> int:
    for k in ("WEB_CONCURRENCY", "UVICORN_WORKERS"):
        v = env.get(k, "").strip()
        if v.isdigit():
            return int(v)
    return 1


def _common(s: Settings, env: Mapping[str, str]) -> list[Check]:
    out: list[Check] = []
    if s.env == "production":
        out.append(Check("PASS", "env", "CG_ENV=production"))
    else:
        msg = f"CG_ENV={s.env}: development keys, API docs and test defaults stay on"
        out.append(Check("FAIL", "env", msg, "set CG_ENV=production"))
    if "*" in s.cors_origins:
        out.append(Check("FAIL", "cors", "CG_CORS_ORIGINS contains '*'", "list the exact dashboard origin(s)"))
    elif any(re.search(r"//(localhost|127\.0\.0\.1)(:|$)", o) for o in s.cors_origins):
        out.append(Check("WARN", "cors", f"CG_CORS_ORIGINS still lists development origins {s.cors_origins}",
                         "list only your public origin, or nothing when the dashboard is served by the API itself"))  # fmt: skip
    else:
        out.append(Check("PASS", "cors", f"CORS origins: {s.cors_origins or 'none (same origin only)'}"))
    if "*" in s.mcp_allowed_origins or "*" in s.mcp_allowed_hosts:
        out.append(Check("FAIL", "mcp-origin", "CG_MCP_ALLOWED_ORIGINS / _HOSTS contain '*' (DNS-rebinding guard off)",
                         "list exact origins and host:port values"))  # fmt: skip
    if env.get("FORWARDED_ALLOW_IPS", "").strip() == "*":
        out.append(Check("FAIL", "forwarded", "FORWARDED_ALLOW_IPS='*': any client can set its own address",
                         "set it to your proxy's address"))  # fmt: skip
    if _workers(env) > 1 and not s.distributed_control:
        out.append(Check("FAIL", "workers", f"{_workers(env)} workers without CG_DISTRIBUTED_CONTROL",
                         "run one process (the image does), or enable distributed control on PostgreSQL"))  # fmt: skip
    if s.distributed_control and (s.database_url or "sqlite").startswith("sqlite"):
        out.append(Check("FAIL", "distributed-db", "distributed control needs PostgreSQL for every enabled plane",
                         "set CG_DATABASE_URL (and CG_DEMO_DATABASE_URL) to PostgreSQL"))  # fmt: skip
    if s.max_request_bytes == 0:
        out.append(Check("WARN", "body-limit", "CG_MAX_REQUEST_BYTES=0 disables the request size limit"))
    if s.expose_api_docs:
        out.append(Check("WARN", "api-docs", "CG_EXPOSE_API_DOCS=true publishes /docs and /openapi.json"))
    return out


def _public_demo(s: Settings, env: Mapping[str, str]) -> list[Check]:
    out: list[Check] = []

    def need(cond: bool, cid: str, ok: str, bad: str, fix: str) -> None:
        out.append(Check("PASS", cid, ok) if cond else Check("FAIL", cid, bad, fix))

    need(not s.live_environment_enabled, "live-plane", "Live plane disabled",
         "the Live plane is enabled on a public demo", "set CG_LIVE_ENVIRONMENT_ENABLED=false")  # fmt: skip
    need(s.public_demo, "public-demo", "visitor isolation on (CG_PUBLIC_DEMO=true)",
         "CG_PUBLIC_DEMO is off: anyone could sign in as any demo identity, including the demo admin",
         "set CG_PUBLIC_DEMO=true")  # fmt: skip
    need(s.demo_mode, "demo-mode", "demo workspace on", "CG_DEMO_MODE=false: there is no workspace to show",
         "set CG_DEMO_MODE=true")  # fmt: skip
    need(not s.live_scenarios_enabled, "live-scenarios", "live scenarios off",
         "CG_LIVE_SCENARIOS_ENABLED=true on a public demo", "set CG_LIVE_SCENARIOS_ENABLED=false")  # fmt: skip
    limiter_on = s.rate_limit == "on" or (s.rate_limit == "auto" and s.public_demo)
    if not limiter_on:
        out.append(Check("WARN", "rate-limit", "in-app rate limiting is off",
                         "only acceptable behind the nginx edge (deploy/nginx/causalgate-public-demo.conf)"))  # fmt: skip
    elif not (s.rate_limit_client_ip_header or s.rate_limit_proxy_hops):
        out.append(Check("WARN", "client-address", "rate limits key on the socket peer: behind a proxy every visitor "
                         "shares one bucket", "Render: CG_RATE_LIMIT_CLIENT_IP_HEADER=cf-connecting-ip; behind your "
                         "nginx: CG_RATE_LIMIT_PROXY_HOPS=1; direct exposure: leave both unset"))  # fmt: skip
    elif env.get("RENDER") and s.rate_limit_client_ip_header.lower() != "cf-connecting-ip":
        out.append(Check("WARN", "client-address", "on Render the trustworthy client header is cf-connecting-ip",
                         "set CG_RATE_LIMIT_CLIENT_IP_HEADER=cf-connecting-ip"))  # fmt: skip
    else:
        how = s.rate_limit_client_ip_header or f"{s.rate_limit_proxy_hops} proxy hop(s)"
        out.append(Check("PASS", "rate-limit", f"in-app rate limiting on, client address from {how}"))
    if _ephemeral(s, env):
        out.append(Check("NOTE", "storage", "data directory is ephemeral: the demo and its audit trail reset on "
                         "every restart or sleep (expected for a public demo)"))  # fmt: skip
    if _secret_len(s.openai_compat_api_key) or s.ollama_enabled or s.openai_compat_enabled:
        out.append(Check("WARN", "providers", "a model provider is configured on a public demo",
                         "the demo needs no provider; remove keys you do not intend to expose to visitors' runs"))  # fmt: skip
    return out


def _private_operator(s: Settings, env: Mapping[str, str]) -> list[Check]:
    out: list[Check] = []
    if s.public_demo:
        out.append(Check("FAIL", "public-demo", "CG_PUBLIC_DEMO=true on a private operator deployment",
                         "set CG_PUBLIC_DEMO=false"))  # fmt: skip
    if not s.live_environment_enabled:
        out.append(Check("WARN", "live-plane", "the Live plane is disabled: this is not an operator deployment"))
    sess, audit = s.session_secret, s.audit_hmac_key
    audit_file = s.audit_hmac_key_file
    if _secret_len(sess) < 32:
        out.append(Check("FAIL", "session-secret", "CG_SESSION_SECRET missing or shorter than 32 bytes",
                         "causalgate keys generate --env"))  # fmt: skip
    if _secret_len(audit) < 32 and not audit_file:
        out.append(Check("FAIL", "audit-key", "audit HMAC key missing or shorter than 32 bytes",
                         "causalgate keys generate --env (or CG_AUDIT_HMAC_KEY_FILE)"))  # fmt: skip
    if sess and audit and _secret_val(sess) == _secret_val(audit):
        out.append(Check("FAIL", "key-separation", "session secret and audit HMAC key are identical",
                         "use two independent random keys"))  # fmt: skip
    has_cp = bool(s.checkpoint_private_key_file or s.checkpoint_private_key_b64) or (
        s.checkpoint_signer == "pkcs11"
    )
    if not has_cp:
        out.append(Check("FAIL", "checkpoint-key", "no Ed25519 checkpoint key (file, CG_CHECKPOINT_PRIVATE_KEY_B64 or "
                         "PKCS#11)", "causalgate keys generate --out <dir> and mount it read-only"))  # fmt: skip
    if _ephemeral(s, env):
        out.append(Check("FAIL", "storage", "data directory is ephemeral: state, keys and the audit trail would be "
                         "lost on restart", "use PostgreSQL or a persistent volume for CG_DATA_DIR"))  # fmt: skip
    if not (s.audit_anchor_dir or s.audit_anchor_url):
        out.append(Check("WARN", "anchoring", "no external audit anchors: tail truncation and rewrites by an HMAC-key "
                         "holder are not detectable", "set CG_AUDIT_ANCHOR_DIR or CG_AUDIT_ANCHOR_URL"))  # fmt: skip
    if not s.oidc_issuer:
        out.append(Check("WARN", "access", "no OIDC: the token login must stay behind an authenticating proxy on a "
                         "private network"))  # fmt: skip
    elif not s.approvals_require_mfa:
        out.append(Check("WARN", "mfa", "OIDC is on but approvals do not require MFA",
                         "set CG_APPROVALS_REQUIRE_MFA=true"))  # fmt: skip
    if s.session_ttl_minutes > 8 * 60:
        out.append(Check("WARN", "session-ttl", f"session TTL {s.session_ttl_minutes} min",
                         "use a short TTL (e.g. CG_SESSION_TTL_MINUTES=60)"))  # fmt: skip
    if s.demo_mode:
        out.append(Check("WARN", "demo-mode", "demo workspace is on (anyone with access can pick demo identities)",
                         "set CG_DEMO_MODE=false unless a training workspace is intended"))  # fmt: skip
    if s.live_scenarios_enabled:
        out.append(Check("NOTE", "live-scenarios", "live scenarios on (read-only / dry-run only)"))
    if not [c for c in out if c.level == "FAIL"]:
        out.append(Check("PASS", "keys", "explicit, separate keys and a checkpoint signer are configured"))
    return out


def _static(env: Mapping[str, str]) -> list[Check]:
    out: list[Check] = []
    base = env.get("CG_BASE_PATH", "/")
    if not (base.startswith("/") and base.endswith("/")):
        out.append(Check("FAIL", "base-path", f"CG_BASE_PATH={base!r} must start and end with '/'",
                         "e.g. CG_BASE_PATH=/causalgate-enterprise/ for GitHub Pages"))  # fmt: skip
    else:
        out.append(Check("PASS", "base-path", f"base path {base}"))
    leaky = sorted(k for k in env if k.startswith("VITE_") and _SECRETISH.search(k))
    if leaky:
        out.append(Check("FAIL", "frontend-secrets", f"{leaky} would be compiled into public JavaScript",
                         "never pass secrets to the frontend build"))  # fmt: skip
    else:
        out.append(Check("PASS", "frontend-secrets", "no secret-looking VITE_* variables"))
    out.append(Check("NOTE", "recorded", "the static showcase replays recorded data; nothing executes"))
    return out


def run(profile: str, settings: Settings | None = None, env: Mapping[str, str] | None = None) -> list[Check]:
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; choose one of {', '.join(PROFILES)}")
    env = dict(os.environ) if env is None else env
    if profile == "static":
        return _static(env)
    s = settings or Settings()
    return _common(s, env) + (_public_demo(s, env) if profile == "public-demo" else _private_operator(s, env))


def as_dicts(checks: list[Check]) -> list[dict[str, str]]:
    return [asdict(c) for c in checks]
