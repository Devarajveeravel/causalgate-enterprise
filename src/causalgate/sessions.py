"""Session registry and revocation.

Every token carries a random ``jti``. A token is valid only if its signature, expiry and environment verify (see
``auth.TokenService``) **and** this registry says it was not revoked:

* per session: ``revoke(jti)`` - e.g. logout, a lost laptop;
* per user: ``revoke_user(user_id)`` sets a cutoff; every token of that user issued before it is refused ("sign out
  everywhere"), including tokens that were never recorded here (internal short-lived tokens, older releases).

Checks are in memory. The process that revokes updates its cache at once; other processes (distributed mode) reload
revocations at most ``CG_REVOCATION_REFRESH_SECONDS`` late, which bounds the revocation latency across processes.
"""

from __future__ import annotations

import secrets
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, select

from causalgate.db.models import AuthSession, SessionCutoff

if TYPE_CHECKING:
    from causalgate.auth import TokenService
    from causalgate.config import Settings
    from causalgate.db import Database


def new_jti() -> str:
    return secrets.token_hex(16)


class SessionRegistry:
    def __init__(self, db: Database, tokens: TokenService, settings: Settings, environment: str):
        self.db = db
        self.tokens = tokens
        self.settings = settings
        self.environment = environment
        self._lock = threading.Lock()
        self._revoked: set[str] = set()
        self._cutoffs: dict[str, int] = {}
        self._loaded_at = 0.0
        self._issued = 0

    # ------------------------------------------------------------------ issue
    def issue(
        self,
        user_id: str,
        auth: str,
        *,
        visitor: str | None = None,
        ttl_seconds: int | None = None,
        user_agent: str | None = None,
        mfa: bool = False,
        idp_subject: str | None = None,
    ) -> str:
        jti = new_jti()
        ttl = ttl_seconds or self.settings.session_ttl_minutes * 60
        token = self.tokens.issue(user_id, ttl, auth=auth, visitor=visitor, jti=jti, mfa=mfa)
        now = datetime.now(UTC)
        with self.db.session() as s:
            s.add(
                AuthSession(
                    jti=jti,
                    user_id=user_id,
                    environment=self.environment,
                    auth_method=auth,
                    visitor=visitor is not None,
                    mfa=mfa,
                    idp_subject=idp_subject,
                    user_agent=(user_agent or "")[:200] or None,
                    issued_at=now,
                    expires_at=now + timedelta(seconds=ttl),
                )
            )
            s.commit()
        self._issued += 1
        if self._issued % 256 == 0:  # bounded growth on a busy public demo, without a separate job
            self.prune(older_than_days=1)
        return token

    # ------------------------------------------------------------------ check
    def _refresh(self, force: bool = False) -> None:
        if not force and time.monotonic() - self._loaded_at < self.settings.revocation_refresh_seconds:
            return
        now = datetime.now(UTC)
        with self.db.session() as s:
            revoked = set(
                s.scalars(
                    select(AuthSession.jti).where(
                        AuthSession.revoked_at.is_not(None), AuthSession.expires_at > now
                    )
                )
            )
            cutoffs = {c.user_id: c.not_after_ms for c in s.scalars(select(SessionCutoff))}
        with self._lock:
            self._revoked, self._cutoffs, self._loaded_at = revoked, cutoffs, time.monotonic()

    def allows(self, claims: dict[str, Any]) -> bool:
        self._refresh()
        jti = claims.get("jti")
        if isinstance(jti, str) and jti in self._revoked:
            return False
        cutoff = self._cutoffs.get(str(claims.get("sub")))
        if cutoff is None:
            return True
        iatm = claims.get("iatm")
        # Tokens without a millisecond issue time count as issued at the start of their second, so a cutoff always
        # covers every such token from its own second (fails towards revocation).
        issued_ms = iatm if isinstance(iatm, int) else int(claims.get("iat", 0)) * 1000
        return issued_ms > cutoff

    # ------------------------------------------------------------------ revoke
    def revoke(self, jti: str, by: str, reason: str = "revoked") -> bool:
        with self.db.session() as s:
            row = s.get(AuthSession, jti)
            if row is None or row.revoked_at is not None:
                return False
            row.revoked_at, row.revoked_by, row.revoke_reason = datetime.now(UTC), by, reason[:200]
            s.commit()
        with self._lock:
            self._revoked.add(jti)
        return True

    def revoke_user(self, user_id: str, by: str, reason: str = "sign out everywhere") -> int:
        now = datetime.now(UTC)
        cutoff_ms = int(time.time() * 1000)
        with self.db.session() as s:
            rows = list(
                s.scalars(
                    select(AuthSession).where(
                        AuthSession.user_id == user_id,
                        AuthSession.revoked_at.is_(None),
                        AuthSession.expires_at > now,
                    )
                )
            )
            for row in rows:
                row.revoked_at, row.revoked_by, row.revoke_reason = now, by, reason[:200]
            cut = s.get(SessionCutoff, user_id)
            if cut is None:
                s.add(SessionCutoff(user_id=user_id, not_after_ms=cutoff_ms, updated_by=by, reason=reason[:200]))
            else:
                cut.not_after_ms, cut.updated_at, cut.updated_by, cut.reason = cutoff_ms, now, by, reason[:200]
            s.commit()
        with self._lock:
            self._revoked.update(r.jti for r in rows)
            self._cutoffs[user_id] = cutoff_ms
        return len(rows)

    def get(self, jti: str) -> dict[str, Any] | None:
        with self.db.session() as s:
            row = s.get(AuthSession, jti)
            return _row(row) if row else None

    def list(self, user_id: str | None = None, active_only: bool = True, limit: int = 200) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        q = select(AuthSession).order_by(AuthSession.issued_at.desc()).limit(limit)
        if user_id:
            q = q.where(AuthSession.user_id == user_id)
        if active_only:
            q = q.where(AuthSession.revoked_at.is_(None), AuthSession.expires_at > now)
        with self.db.session() as s:
            return [_row(r) for r in s.scalars(q)]

    def prune(self, older_than_days: int = 7) -> int:
        """Drop records that expired long ago (revocations of expired tokens no longer matter)."""
        cutoff = datetime.now(UTC) - timedelta(days=older_than_days)
        with self.db.session() as s:
            n = s.execute(delete(AuthSession).where(AuthSession.expires_at < cutoff)).rowcount or 0  # type: ignore[attr-defined]
            s.commit()
        return int(n)


def _row(r: AuthSession) -> dict[str, Any]:
    return {
        "jti": r.jti,
        "user_id": r.user_id,
        "environment": r.environment,
        "auth_method": r.auth_method,
        "visitor": r.visitor,
        "mfa": r.mfa,
        "user_agent": r.user_agent,
        "issued_at": r.issued_at.isoformat(),
        "expires_at": r.expires_at.isoformat(),
        "revoked_at": r.revoked_at.isoformat() if r.revoked_at else None,
        "revoked_by": r.revoked_by,
        "revoke_reason": r.revoke_reason,
    }
