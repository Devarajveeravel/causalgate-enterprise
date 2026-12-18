"""OpenID Connect single sign-on for the Live control plane (authorization code flow + PKCE).

Security properties, each covered by ``tests/test_oidc.py`` against a mock identity provider:

* ``state`` (CSRF), ``nonce`` (ID-token replay) and the PKCE ``code_verifier`` live server-side, hashed by state,
  valid for 10 minutes and usable once;
* ID tokens are verified against the provider's JWKS: asymmetric algorithms only (``none`` and HMAC are refused),
  ``iss`` must equal the configured issuer, ``aud`` must contain the client id (``azp`` checked when there are several
  audiences), ``exp``/``iat`` with 60 s leeway, ``nonce`` must match;
* the provider authenticates people; **authorisation stays in CausalGate**: the user must already exist and be
  active, and roles come from CausalGate, never from token claims;
* roles listed in ``CG_OIDC_REQUIRE_MFA_ROLES`` may sign in only when ``amr``/``acr`` shows multi-factor
  authentication; the session token records ``mfa`` so approvals can demand it (``CG_APPROVALS_REQUIRE_MFA``);
* the browser receives a one-time completion code (60 s), never a token in a URL; the session token is minted when the
  code is redeemed, so no usable credential is stored at rest.

This is an OIDC relying party, not an identity provider. SAML is not implemented: deployments that use SAML put an
OIDC bridge (Keycloak, Dex, Entra ID, Okta and most IdPs speak both) in front.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from sqlalchemy import delete, select

from causalgate.db.models import OidcLoginState, User

if TYPE_CHECKING:
    from causalgate.config import Settings
    from causalgate.container import Container

ALLOWED_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
STATE_TTL = timedelta(minutes=10)
COMPLETION_TTL = timedelta(seconds=60)
LEEWAY_S = 60


class OidcError(Exception):
    """A sign-in that must be refused. ``public`` is safe to show to the browser."""

    def __init__(self, public: str, status: int = 400):
        super().__init__(public)
        self.public = public
        self.status = status


def _h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def _loopback(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _safe_next(path: str | None) -> str:
    """Only same-site relative paths survive (no open redirect via ``next``)."""
    if not path or not path.startswith("/") or path.startswith("//") or "\\" in path or len(path) > 300:
        return "/"
    return path


@dataclass
class ProviderMetadata:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    fetched_at: float


class OidcClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        self._transport = transport
        self._meta: ProviderMetadata | None = None
        self._jwks: jwt.PyJWKSet | None = None
        self._jwks_at = 0.0

    # ------------------------------------------------------------------ configuration
    @property
    def enabled(self) -> bool:
        s = self.settings
        return bool(s.oidc_issuer and s.oidc_client_id and s.oidc_redirect_uri)

    def config_problems(self) -> list[str]:
        s = self.settings
        problems: list[str] = []
        if not self.enabled:
            return ["CG_OIDC_ISSUER, CG_OIDC_CLIENT_ID and CG_OIDC_REDIRECT_URI must all be set"]
        for name, url in (("CG_OIDC_ISSUER", s.oidc_issuer), ("CG_OIDC_REDIRECT_URI", s.oidc_redirect_uri)):
            scheme = urlsplit(str(url)).scheme
            if scheme != "https" and not (s.oidc_allow_insecure_http and scheme == "http" and _loopback(str(url))):
                problems.append(
                    f"{name} must use https (plain http is allowed only on loopback for local testing)"
                )
        return problems

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self._transport, timeout=10.0, follow_redirects=False)

    def _check_endpoint(self, url: str, what: str) -> str:
        scheme = urlsplit(url).scheme
        if scheme == "https" or (self.settings.oidc_allow_insecure_http and scheme == "http" and _loopback(url)):
            return url
        raise OidcError(f"identity provider {what} must use https", 502)

    async def metadata(self) -> ProviderMetadata:
        if self._meta and time.time() - self._meta.fetched_at < 3600:
            return self._meta
        issuer = str(self.settings.oidc_issuer).rstrip("/")
        async with self._client() as client:
            r = await client.get(f"{issuer}/.well-known/openid-configuration")
        if r.status_code != 200:
            raise OidcError("identity provider discovery failed", 502)
        doc = r.json()
        if str(doc.get("issuer", "")).rstrip("/") != issuer:
            raise OidcError("identity provider discovery returned a different issuer", 502)
        self._meta = ProviderMetadata(
            issuer=str(doc["issuer"]),
            authorization_endpoint=self._check_endpoint(
                str(doc["authorization_endpoint"]), "authorization endpoint"
            ),
            token_endpoint=self._check_endpoint(str(doc["token_endpoint"]), "token endpoint"),
            jwks_uri=self._check_endpoint(str(doc["jwks_uri"]), "JWKS endpoint"),
            fetched_at=time.time(),
        )
        return self._meta

    async def jwks(self, force: bool = False) -> jwt.PyJWKSet:
        if self._jwks is not None and not force and time.time() - self._jwks_at < 3600:
            return self._jwks
        meta = await self.metadata()
        async with self._client() as client:
            r = await client.get(meta.jwks_uri)
        if r.status_code != 200:
            raise OidcError("identity provider JWKS fetch failed", 502)
        self._jwks, self._jwks_at = jwt.PyJWKSet.from_dict(r.json()), time.time()
        return self._jwks

    # ------------------------------------------------------------------ flow
    async def begin(self, c: Container, next_path: str | None) -> str:
        """Create state/nonce/PKCE server-side and return the provider authorization URL."""
        meta = await self.metadata()
        state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(64)
        now = datetime.now(UTC)
        with c.db.session() as s:
            s.execute(delete(OidcLoginState).where(OidcLoginState.expires_at < now))
            s.add(
                OidcLoginState(
                    id=_h(state),
                    kind="state",
                    nonce=nonce,
                    code_verifier=verifier,
                    next_path=_safe_next(next_path),
                    payload={},
                    created_at=now,
                    expires_at=now + STATE_TTL,
                )
            )
            s.commit()
        query = {
            "response_type": "code",
            "client_id": self.settings.oidc_client_id,
            "redirect_uri": self.settings.oidc_redirect_uri,
            "scope": self.settings.oidc_scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": _pkce_challenge(verifier),
            "code_challenge_method": "S256",
        }
        return f"{meta.authorization_endpoint}?{urlencode(query)}"

    def _take(self, c: Container, key: str, kind: str) -> OidcLoginState:
        """Fetch and delete a one-time row; refuse missing, wrong-kind or expired rows."""
        now = datetime.now(UTC)
        with c.db.session() as s:
            row = s.get(OidcLoginState, _h(key))
            if row is None or row.kind != kind:
                raise OidcError("unknown or already used sign-in request", 400)
            s.delete(row)
            s.commit()
            s.expunge(row)
        if row.expires_at < now:
            raise OidcError("sign-in request expired; start again", 400)
        return row

    async def verify_id_token(self, id_token: str, nonce: str) -> dict[str, Any]:
        meta = await self.metadata()
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as exc:
            raise OidcError("malformed ID token", 401) from exc
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS:
            raise OidcError(f"ID token algorithm {alg!r} is not accepted", 401)
        kid = header.get("kid")
        key = None
        for attempt in (False, True):  # one forced refresh handles provider key rotation
            keys = await self.jwks(force=attempt)
            key = next((k for k in keys.keys if kid is None or k.key_id == kid), None)
            if key is not None:
                break
        if key is None:
            raise OidcError("ID token signed with an unknown key", 401)
        try:
            claims = jwt.decode(
                id_token,
                key=key.key,
                algorithms=[alg],
                audience=self.settings.oidc_client_id,
                issuer=meta.issuer,
                leeway=LEEWAY_S,
                options={"require": ["iss", "sub", "aud", "exp", "iat"]},
            )
        except jwt.PyJWTError as exc:
            raise OidcError(f"ID token rejected: {type(exc).__name__}", 401) from exc
        aud = claims.get("aud")
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.settings.oidc_client_id:
            raise OidcError("ID token azp does not match this client", 401)
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OidcError("ID token nonce mismatch", 401)
        return claims

    def mfa_from(self, claims: dict[str, Any]) -> bool:
        amr = claims.get("amr") or []
        if isinstance(amr, str):
            amr = [amr]
        if any(str(m).lower() in self.settings.oidc_mfa_amr for m in amr):
            return True
        return str(claims.get("acr", "")) in self.settings.oidc_mfa_acr

    async def callback(self, c: Container, code: str, state: str) -> tuple[str, str]:
        """Finish the flow. Returns (one-time completion code, next path)."""
        row = self._take(c, state, "state")
        meta = await self.metadata()
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.settings.oidc_redirect_uri,
            "client_id": self.settings.oidc_client_id,
            "code_verifier": row.code_verifier,
        }
        auth: httpx.Auth | None = None
        if self.settings.oidc_client_secret:
            auth = httpx.BasicAuth(str(self.settings.oidc_client_id), self.settings.oidc_client_secret)
        async with self._client() as client:
            headers = {"Accept": "application/json"}
            if auth is not None:
                r = await client.post(meta.token_endpoint, data=form, auth=auth, headers=headers)
            else:
                r = await client.post(meta.token_endpoint, data=form, headers=headers)
        if r.status_code != 200:
            raise OidcError("the identity provider refused the authorization code", 401)
        id_token = r.json().get("id_token")
        if not isinstance(id_token, str):
            raise OidcError("the identity provider returned no ID token", 401)
        claims = await self.verify_id_token(id_token, str(row.nonce))
        username = claims.get(self.settings.oidc_username_claim)
        if not isinstance(username, str) or not username:
            raise OidcError(f"ID token has no '{self.settings.oidc_username_claim}' claim", 401)
        with c.db.session() as s:
            user = s.scalar(select(User).where(User.username == username, User.is_active.is_(True)))
            if user is None:
                c.audit.append(
                    "oidc", "auth.sso_denied", "user", username, {"reason": "no active CausalGate user"}
                )
                raise OidcError("this identity has no active CausalGate account", 403)
            uid, role = user.id, user.role
        mfa = self.mfa_from(claims)
        if role in self.settings.oidc_require_mfa_roles and not mfa:
            c.audit.append("oidc", "auth.sso_denied", "user", uid, {"reason": "mfa required", "role": role})
            raise OidcError(
                f"the '{role}' role requires multi-factor authentication at the identity provider", 403
            )
        completion = secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        with c.db.session() as s:
            s.add(
                OidcLoginState(
                    id=_h(completion),
                    kind="completion",
                    payload={"uid": uid, "mfa": mfa, "sub": str(claims["sub"])[:255]},
                    created_at=now,
                    expires_at=now + COMPLETION_TTL,
                )
            )
            s.commit()
        return completion, str(row.next_path or "/")

    def complete(self, c: Container, completion: str, user_agent: str | None) -> dict[str, Any]:
        row = self._take(c, completion, "completion")
        uid, mfa, sub = row.payload["uid"], bool(row.payload.get("mfa")), row.payload.get("sub")
        token = c.sessions.issue(uid, "oidc", mfa=mfa, idp_subject=sub, user_agent=user_agent)
        c.audit.append(uid, "auth.sso_login", "user", uid, {"mfa": mfa, "environment": c.environment})
        return {"token": token, "expires_in": c.settings.session_ttl_minutes * 60, "mfa": mfa}
