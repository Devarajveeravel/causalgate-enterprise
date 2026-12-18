"""A minimal OpenID Connect identity provider for tests and local development only.

It signs ID tokens with a freshly generated RSA key, supports the authorization code flow with PKCE (S256) and
auto-approves a configurable user, so the relying-party code in ``causalgate.oidc`` can be exercised end to end
without a real IdP. ``tamper`` produces deliberately invalid tokens for negative tests. **Never deploy this.**

Run locally:  python -m causalgate.testing.mock_idp --port 9400 --client-id causalgate \
                  --redirect-uri http://127.0.0.1:8000/api/auth/oidc/callback --user sam --amr pwd,otp
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse


@dataclass
class MockIdp:
    issuer: str
    client_id: str
    redirect_uris: list[str]
    client_secret: str | None = None
    user: str = "sam"
    amr: list[str] = field(default_factory=lambda: ["pwd", "otp"])
    tamper: str | None = (
        None  # wrong_iss | wrong_aud | expired | alg_none | hs256 | nonce | unknown_kid | other_key
    )
    kid: str = "mock-1"
    _codes: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.token_requests = 0

    def jwks(self) -> dict[str, Any]:
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        return {"keys": [jwk | {"kid": self.kid, "use": "sig", "alg": "RS256"}]}

    def id_token(self, nonce: str) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": f"idp|{self.user}",
            "aud": self.client_id,
            "iat": now,
            "exp": now + 300,
            "nonce": nonce,
            "preferred_username": self.user,
            "amr": self.amr,
        }
        key, kid, alg = self.key, self.kid, "RS256"
        t = self.tamper
        if t == "wrong_iss":
            claims["iss"] = "https://evil.example"
        elif t == "wrong_aud":
            claims["aud"] = "another-client"
        elif t == "expired":
            claims["iat"], claims["exp"] = now - 7200, now - 3600
        elif t == "nonce":
            claims["nonce"] = "not-the-nonce"
        elif t == "unknown_kid":
            kid = "rotated-away"
        elif t == "other_key":
            key = self.other_key
        if t == "alg_none":
            return jwt.encode(claims, None, algorithm="none", headers={"kid": kid})  # type: ignore[arg-type]
        if t == "hs256":  # classic key-confusion attempt: HMAC keyed with public material
            return jwt.encode(claims, "x" * 32 + self.client_id, algorithm="HS256", headers={"kid": kid})
        return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})

    def app(self) -> FastAPI:
        api = FastAPI(title="mock OIDC IdP (tests only)")

        @api.get("/.well-known/openid-configuration")
        def discovery() -> dict[str, Any]:
            return {
                "issuer": self.issuer,
                "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token",
                "jwks_uri": f"{self.issuer}/jwks",
                "response_types_supported": ["code"],
                "code_challenge_methods_supported": ["S256"],
                "id_token_signing_alg_values_supported": ["RS256"],
            }

        @api.get("/jwks")
        def jwks() -> dict[str, Any]:
            return self.jwks()

        @api.get("/authorize")
        def authorize(request: Request) -> RedirectResponse:
            q = request.query_params
            if q.get("client_id") != self.client_id or q.get("redirect_uri") not in self.redirect_uris:
                raise HTTPException(400, "unknown client or redirect_uri")
            if q.get("response_type") != "code" or q.get("code_challenge_method") != "S256":
                raise HTTPException(400, "code flow with PKCE S256 required")
            code = secrets.token_urlsafe(24)
            self._codes[code] = {
                "challenge": q.get("code_challenge"),
                "nonce": q.get("nonce"),
                "redirect_uri": q.get("redirect_uri"),
                "at": time.time(),
            }
            return RedirectResponse(
                f"{q['redirect_uri']}?{urlencode({'code': code, 'state': q.get('state')})}", 302
            )

        @api.post("/token")
        def token(
            request: Request,
            grant_type: str = Form(...),
            code: str = Form(...),
            redirect_uri: str = Form(...),
            client_id: str = Form(...),
            code_verifier: str = Form(...),
        ) -> dict[str, Any]:
            self.token_requests += 1
            entry = self._codes.pop(code, None)  # single use
            if grant_type != "authorization_code" or entry is None or time.time() - entry["at"] > 60:
                raise HTTPException(400, "invalid_grant")
            if client_id != self.client_id or redirect_uri != entry["redirect_uri"]:
                raise HTTPException(400, "invalid_client")
            if self.client_secret is not None:
                expected = base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
                if request.headers.get("authorization") != f"Basic {expected}":
                    raise HTTPException(401, "invalid_client")
            digest = (
                base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).rstrip(b"=").decode()
            )
            if digest != entry["challenge"]:
                raise HTTPException(400, "invalid_grant (PKCE)")
            return {
                "access_token": secrets.token_urlsafe(16),
                "token_type": "Bearer",
                "id_token": self.id_token(entry["nonce"]),
            }

        return api


def main() -> None:  # pragma: no cover - manual local use
    import uvicorn

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=9400)
    ap.add_argument("--client-id", default="causalgate")
    ap.add_argument("--redirect-uri", action="append", required=True)
    ap.add_argument("--user", default="sam")
    ap.add_argument("--amr", default="pwd,otp")
    a = ap.parse_args()
    idp = MockIdp(f"http://127.0.0.1:{a.port}", a.client_id, a.redirect_uri, user=a.user, amr=a.amr.split(","))
    uvicorn.run(idp.app(), host="127.0.0.1", port=a.port)


if __name__ == "__main__":  # pragma: no cover
    main()
