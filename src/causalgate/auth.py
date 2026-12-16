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
}
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"*"},
    "approver": _READ_ALL
    | {"runs:replay", "approvals:decide", "governance:approve", "audit:verify", "evidence:export"},
    "support_agent": _READ_ALL | {"resolveops:run", "gateway:use"},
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

    def can(self, permission: str) -> bool:
        return "*" in self.permissions or permission in self.permissions

    @classmethod
    def from_user(cls, u: User) -> Principal:
        return cls(
            u.id,
            u.username,
            u.display_name,
            u.role,
            u.department,
            u.clearance,
            frozenset(ROLE_PERMISSIONS.get(u.role, set())),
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
        }


SYSTEM_PRINCIPAL = Principal("system", "system", "CausalGate System", "admin", "it", 2, frozenset({"*"}))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


class TokenService:
    PREFIX = "cgs"

    def __init__(self, secret: bytes, ttl_minutes: int):
        self._secret = secret
        self._ttl = ttl_minutes * 60

    def issue(self, user_id: str, ttl_seconds: int | None = None) -> str:
        now = int(time.time())
        body = _b64(json.dumps({"sub": user_id, "iat": now, "exp": now + (ttl_seconds or self._ttl)}).encode())
        sig = _b64(hmac.new(self._secret, f"{self.PREFIX}.{body}".encode(), hashlib.sha256).digest())
        return f"{self.PREFIX}.{body}.{sig}"

    def verify(self, token: str) -> str | None:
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
        if int(claims.get("exp", 0)) < time.time():
            return None
        return str(claims.get("sub"))


async def get_container(request: Request) -> Container:
    return request.app.state.container


def principal_from_token(container: Container, token: str | None) -> Principal | None:
    if not token:
        return None
    user_id = container.tokens.verify(token)
    if user_id is None:
        return None
    cached = container.principal_cache.get(user_id)
    if cached is not None:
        return cached
    with container.db.session() as s:
        user = s.scalar(select(User).where(User.id == user_id, User.is_active.is_(True)))
        if user is None:
            return None
        p = Principal.from_user(user)
    container.principal_cache[user_id] = p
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
