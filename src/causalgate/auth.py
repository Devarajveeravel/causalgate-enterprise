"""Principals, role-based permissions and HMAC-signed session tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select

from causalgate.db.models import User

if TYPE_CHECKING:
    from causalgate.container import Container

CLEARANCE = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}

_READ_ALL = {
    "overview:read",
    "runs:read",
    "gateway:read",
    "mcp:read",
    "bench:read",
    "attacklab:read",
    "governance:read",
    "resolveops:read",
    "rag:query",
    "scenarios:read",
}
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"*"},
    "approver": _READ_ALL
    | {
        "runs:replay",
        "approvals:decide",
        "governance:approve",
        "audit:verify",
        "evidence:export",
        "scenarios:run",
    },
    "support_agent": _READ_ALL | {"resolveops:run", "gateway:use", "scenarios:run"},
    "hr_manager": _READ_ALL | {"rag:ingest"},
    "security_analyst": _READ_ALL
    | {
        "runs:replay",
        "mcp:manage",
        "mcp:evaluate",
        "attacklab:run",
        "audit:verify",
        "evidence:export",
        "governance:propose",
        "bench:run",
        "scenarios:run",
        "scenarios:run_live",
    },
    "viewer": set(_READ_ALL),
}


@dataclass(frozen=True)
class Principal:
    id: str
    username: str
    display_name: str
    role: str
    department: str
    clearance: int
    permissions: frozenset[str] = field(default_factory=frozenset)
    environment: str = "live"  # demo | live | sandbox - which control plane issued the session
    auth_method: str = "operator"  # demo (identity picker) | operator (CLI / SSO-issued)

    def can(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions

    @classmethod
    def from_user(cls, u: User, environment: str = "live", auth_method: str = "operator") -> Principal:
        return cls(
            u.id,
            u.username,
            u.display_name,
            u.role,
            u.department,
            u.clearance,
            frozenset(ROLE_PERMISSIONS.get(u.role, set())),
            environment,
            auth_method,
        )

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role,
            "department": self.department,
            "clearance": self.clearance,
            "permissions": sorted(self.permissions),
            "environment": self.environment,
            "auth_method": self.auth_method,
        }


SYSTEM_PRINCIPAL = Principal("system", "system", "CausalGate System", "admin", "it", 2, frozenset({"*"}))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


class TokenService:
    """HMAC-signed session tokens ``cgs.<claims>.<sig>``.

    Claims bind a session to one environment (``env``) and record how it was obtained (``auth``). Each environment
    has its own signing secret, so a token minted by the demo workspace cannot verify against the live control plane
    (and vice versa) even before the explicit claim checks run.
    """

    PREFIX = "cgs"

    def __init__(self, secret: bytes, ttl_minutes: int, environment: str = "live"):
        self._secret = secret
        self._ttl = ttl_minutes * 60
        self.environment = environment

    def issue(self, user_id: str, ttl_seconds: int | None = None, auth: str = "operator") -> str:
        now = int(time.time())
        claims = {
            "sub": user_id,
            "iat": now,
            "exp": now + (ttl_seconds or self._ttl),
            "env": self.environment,
            "auth": auth,
        }
        body = _b64(json.dumps(claims).encode())
        sig = _b64(hmac.new(self._secret, f"{self.PREFIX}.{body}".encode(), hashlib.sha256).digest())
        return f"{self.PREFIX}.{body}.{sig}"

    def claims(self, token: str) -> dict[str, Any] | None:
        try:
            prefix, body, sig = token.split(".")
        except ValueError:
            return None
        if prefix != self.PREFIX:
            return None
        expected = _b64(hmac.new(self._secret, f"{prefix}.{body}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(expected, sig):
            return None
        try:
            claims = json.loads(_unb64(body))
        except (ValueError, json.JSONDecodeError):
            return None
        if not isinstance(claims, dict) or int(claims.get("exp", 0)) < time.time():
            return None
        if claims.get("env", self.environment) != self.environment:
            return None
        return claims

    def verify(self, token: str) -> str | None:
        c = self.claims(token)
        return str(c.get("sub")) if c else None

    @classmethod
    def peek_environment(cls, token: str) -> str | None:
        """Unverified routing hint only: picks which environment's secret will verify the token."""
        try:
            prefix, body, _ = token.split(".")
            if prefix != cls.PREFIX:
                return None
            env = json.loads(_unb64(body)).get("env")
        except (ValueError, json.JSONDecodeError, AttributeError):
            return None
        return env if env in ("demo", "live") else None


async def get_container(request: Request) -> Container:
    """Resolve the control plane for this request from server-verified credentials, never from client state."""
    envs = getattr(request.app.state, "environments", None)
    if envs is None:
        return request.app.state.container
    return envs.for_request(request)


def principal_from_token(container: Container, token: str | None) -> Principal | None:
    if not token:
        return None
    claims = container.tokens.claims(token)
    if claims is None:
        return None
    env = str(claims.get("env", container.environment))
    auth_method = str(claims.get("auth", "operator"))
    if env != container.environment:
        return None
    if env == "live" and auth_method == "demo":  # demo identities are never valid on the live control plane
        return None
    user_id = str(claims.get("sub"))
    cache_key = f"{user_id}|{auth_method}"
    cached = container.principal_cache.get(cache_key)
    if cached is not None:
        return cached
    with container.db.session() as s:
        user = s.scalar(select(User).where(User.id == user_id, User.is_active.is_(True)))
        if user is None:
            return None
        p = Principal.from_user(user, container.environment, auth_method)
    container.principal_cache[cache_key] = p
    return p


def bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


async def get_principal(request: Request, container: Container = Depends(get_container)) -> Principal:
    p = principal_from_token(container, bearer_token(request))
    if p is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid session token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return p


def require(permission: str):
    async def _dep(principal: Principal = Depends(get_principal)) -> Principal:
        if not principal.can(permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail=f"Permission '{permission}' required")
        return principal

    return _dep
