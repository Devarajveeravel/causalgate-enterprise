"""Runtime configuration. Every value can be overridden with a ``CG_`` environment variable."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from mcp.types.version import KNOWN_PROTOCOL_VERSIONS
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CG_", env_file=".env", extra="ignore")

    env: Literal["development", "staging", "production", "test"] = "development"
    data_dir: Path = Path("./data")
    database_url: str = ""  # default derived from data_dir (SQLite)

    # Demo login lets the dashboard switch between seeded synthetic users. Disable outside demos:
    # tokens can then only be issued by an operator with `causalgate auth issue-token`.
    demo_mode: bool = True
    session_ttl_minutes: int = 12 * 60
    session_secret: SecretStr | None = None

    # Audit key material is externalizable: point these at a mounted secret / KMS-exported file.
    audit_hmac_key: SecretStr | None = None
    audit_hmac_key_file: Path | None = None
    checkpoint_private_key_file: Path | None = None
    # The same PEM as one base64 line, for hosts that deliver secrets only as environment variables (PaaS, CI).
    checkpoint_private_key_b64: SecretStr | None = None
    checkpoint_interval: int = 200
    # Assurance loop (1.4.0): journal governed decisions (Policy Time Machine), issue Decision Receipts and charge
    # autonomy budgets. The journal keeps the tool arguments needed for replay; oldest sealed batches are pruned
    # beyond decision_journal_max entries (bundles already handed out stay verifiable offline).
    decision_journal: bool = True
    decision_journal_max: int = 20000
    public_demo_redteam_runs_per_hour: int = 6
    demo_traffic: bool = (
        False  # synthetic governed traffic on the demo plane at boot (always on for a public demo)
    )

    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173"]
    )
    mcp_allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173"]
    )
    mcp_allowed_hosts: list[str] = Field(
        default_factory=lambda: ["127.0.0.1:*", "localhost:*", "[::1]:*", "testserver", "causalgate:*"]
    )
    mcp_protocol_versions: list[str] = Field(default_factory=lambda: list(KNOWN_PROTOCOL_VERSIONS))

    # Providers. The mock provider is always available so everything runs offline.
    mock_latency_ms: int = 0
    ollama_enabled: bool = False
    ollama_base_url: str = "http://localhost:11434"
    openai_compat_enabled: bool = False
    openai_compat_base_url: str = "http://localhost:8001/v1"
    openai_compat_api_key: SecretStr | None = None

    # Caching
    cache_ttl_seconds: int = 3600
    cache_max_entries: int = 5000
    semantic_cache_enabled: bool = False
    semantic_cache_threshold: float = 0.95
    redis_url: str | None = None

    # RAG
    embedder: Literal["hash", "fastembed"] = "hash"
    fastembed_model: str = "BAAI/bge-small-en-v1.5"
    rag_confidence_threshold: float = 0.32
    rag_top_k: int = 5

    # MCP / security engine
    ssrf_resolve_dns: bool = False
    ticket_backend: Literal["sqlite", "jira"] = "sqlite"
    jira_base_url: str | None = None  # None -> the in-process mock Jira REST server

    # Benchmark judge (optional, local only)
    llm_judge_model: str = "llama3.2:3b"

    log_level: str = "INFO"

    # Environments (see causalgate.environments). The demo environment follows demo_mode unless set explicitly.
    demo_environment_enabled: bool | None = None
    live_environment_enabled: bool = True
    mcp_drift_interval_s: float = 30.0  # periodic MCP definition re-sync (drift watch) per enabled plane
    # HTTP hardening. API docs default to on outside production; /metrics needs a scrape token in production.
    expose_api_docs: bool | None = None
    metrics_token: str | None = None
    max_request_bytes: int = 1_048_576  # 1 MiB; 0 disables (not recommended)
    # Exactly one serving API process per deployment (scenario controls are process-local). Disable only for tests.
    single_process_lease: bool = True
    # Public interactive demo (profile B): visitor-scoped sessions, no admin identity, read-only shared workspace,
    # per-visitor quotas. Requires CG_LIVE_ENVIRONMENT_ENABLED=false (checked at startup).
    public_demo: bool = False
    public_demo_executions_per_hour: int = 30
    public_demo_benchmark_runs_per_hour: int = 3
    public_demo_concurrent_per_visitor: int = 1
    # In-app per-client rate limiting with the nginx edge's zones (src/causalgate/ratelimit.py). "auto" turns it on for
    # public demos, so a demo on a host without nginx (PaaS) is still protected. Behind a proxy you control set
    # CG_RATE_LIMIT_PROXY_HOPS=1 (the client address is then read from that proxy's X-Forwarded-For entry).
    rate_limit: Literal["auto", "on", "off"] = "auto"
    rate_limit_proxy_hops: int = Field(0, ge=0, le=5)
    rate_limit_client_ip_header: str = Field("", pattern=r"^[A-Za-z0-9-]*$")  # e.g. cf-connecting-ip (Render)
    # Scenario engine limits
    scenario_timeout_s: float = 90.0
    scenario_max_concurrent: int = 3
    scenario_sandbox_retention: int = 30
    scenario_max_events: int = 2000
    # Executions (and their events) kept per plane; 0 keeps everything. Demo workspaces default to 500 so a public
    # demonstration cannot grow its database without bound.
    scenario_execution_retention: int = 0
    # Live scenario runs (read-only / dry-run handlers only) are opt-in: an operator enables them explicitly.
    live_scenarios_enabled: bool = False
    # Sessions: every token carries a jti; revocations and per-user cutoffs are refreshed from the database at most
    # this many seconds late in other processes (immediately in the process that revoked).
    revocation_refresh_seconds: float = 2.0
    # Approvals and governance approvals require a session with MFA (an OIDC login whose amr/acr shows MFA).
    approvals_require_mfa: bool = False
    # OpenID Connect single sign-on for the Live plane (authorization code + PKCE). Users must already exist and be
    # active in CausalGate; roles come from CausalGate, never from the identity provider.
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_redirect_uri: str | None = None  # https://<host>/api/auth/oidc/callback
    oidc_scopes: str = "openid profile email"
    oidc_username_claim: str = "preferred_username"
    oidc_require_mfa_roles: list[str] = Field(default_factory=lambda: ["admin", "approver", "security_analyst"])
    oidc_mfa_amr: list[str] = Field(default_factory=lambda: ["mfa", "otp", "hwk", "swk", "fpt", "sc", "pop"])
    oidc_mfa_acr: list[str] = Field(default_factory=list)
    oidc_frontend_url: str = ""  # where the browser lands after login ("" = same origin as the API)
    oidc_allow_insecure_http: bool = False  # only for local testing against a mock IdP on 127.0.0.1
    # Multi-process (distributed) control: several API processes serve one deployment. Needs every enabled plane on
    # PostgreSQL (CG_DATABASE_URL and CG_DEMO_DATABASE_URL) and shared keys; Redis is recommended for notifications.
    distributed_control: bool = False
    demo_database_url: str | None = None  # demo workspace database (default: SQLite in the data directory)
    control_redis_url: str | None = None  # notification channel for distributed control (default: CG_REDIS_URL)
    # Audit anchoring: every signed checkpoint (and an explicit `audit anchor`) is exported to this write-once sink.
    audit_anchor_dir: Path | None = None
    audit_anchor_url: str | None = None  # optional HTTP(S) endpoint that receives anchor JSON (POST)
    audit_anchor_interval_s: float = 300.0  # time-based checkpoint+anchor when the head advanced (bounds the gap)
    # Audit checkpoint signing: "file" (Ed25519 PEM, CG_CHECKPOINT_PRIVATE_KEY_FILE) or "pkcs11" (key stays in an HSM).
    checkpoint_signer: Literal["file", "pkcs11"] = "file"
    pkcs11_module_path: str | None = None  # e.g. /usr/lib/softhsm/libsofthsm2.so or the vendor's module
    pkcs11_token_label: str | None = None
    pkcs11_key_label: str = "causalgate-checkpoint"
    pkcs11_pin: SecretStr | None = None
    # OpenTelemetry tracing (OTLP/HTTP). Off unless an endpoint is set.
    otel_endpoint: str | None = None
    otel_service_name: str = "causalgate"

    @property
    def api_docs_enabled(self) -> bool:
        return self.expose_api_docs if self.expose_api_docs is not None else self.env != "production"

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.data_dir / 'causalgate.db').resolve()}"

    @property
    def keys_dir(self) -> Path:
        return self.data_dir / "keys"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.keys_dir.chmod(0o700)
        except OSError:  # pragma: no cover - non-POSIX filesystems
            pass


@lru_cache
def get_settings() -> Settings:
    return Settings()
