"""Session revocation (per session, per user, across processes) and OIDC single sign-on against a mock IdP."""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from causalgate.app import create_app
from causalgate.db.models import User
from causalgate.oidc import OidcClient, _safe_next
from causalgate.sessions import SessionRegistry
from causalgate.testing.mock_idp import MockIdp
from tests.conftest import login, make_settings

ISSUER = "http://127.0.0.1:9400"
REDIRECT = "http://127.0.0.1:8000/api/auth/oidc/callback"


def _uid(c, username: str) -> str:
    with c.db.session() as s:
        return s.scalar(select(User.id).where(User.username == username))


# --------------------------------------------------------------------------- sessions
@pytest.fixture(scope="module")
def app_client(tmp_path_factory):
    app = create_app(make_settings(tmp_path_factory.mktemp("sess")), background=False)
    with TestClient(app) as tc:
        yield app, tc


def test_every_login_is_a_recorded_session_with_jti(app_client) -> None:
    _app, tc = app_client
    h = login(tc, "sam.security")
    me = tc.get("/api/auth/me", headers=h).json()
    assert me["session_id"] and len(me["session_id"]) == 32
    mine = tc.get("/api/auth/sessions", headers=h).json()
    assert any(s["jti"] == me["session_id"] and s["current"] for s in mine)


def test_logout_revokes_only_that_session(app_client) -> None:
    _, tc = app_client
    a, b = login(tc, "priya.approver"), login(tc, "priya.approver")
    assert tc.post("/api/auth/logout", headers=a).json()["revoked"] is True
    assert tc.get("/api/auth/me", headers=a).status_code == 401
    assert tc.get("/api/auth/me", headers=b).status_code == 200  # other session of the same user survives
    assert tc.post("/api/auth/logout", headers=a).status_code == 401  # a revoked token cannot act again


def test_sign_out_everywhere_and_admin_revocation(app_client) -> None:
    app, tc = app_client
    a, b = login(tc, "alex.agent"), login(tc, "alex.agent")
    assert tc.post("/api/auth/sessions/revoke-mine", headers=a).json()["revoked_sessions"] >= 2
    assert tc.get("/api/auth/me", headers=a).status_code == 401
    assert tc.get("/api/auth/me", headers=b).status_code == 401
    fresh = login(tc, "alex.agent")  # issued after the cutoff: valid
    assert tc.get("/api/auth/me", headers=fresh).status_code == 200
    # a token without a jti (internal / pre-1.3) issued before the cutoff is refused too
    demo = app.state.environments.demo
    uid = _uid(demo, "victor.viewer")
    legacy = demo.tokens.issue(uid, auth="demo")
    admin = login(tc, "admin")
    jti = tc.get("/api/auth/me", headers=login(tc, "victor.viewer")).json()["session_id"]
    listed = tc.get("/api/admin/sessions", params={"user_id": uid}, headers=admin).json()
    assert any(s["jti"] == jti for s in listed)
    assert tc.post(f"/api/admin/sessions/{jti}/revoke", headers=admin).json()["revoked"] is True
    assert tc.post(f"/api/admin/sessions/{jti}/revoke", headers=admin).status_code == 404
    assert tc.get("/api/auth/me", headers={"Authorization": f"Bearer {legacy}"}).status_code == 200
    r = tc.post("/api/admin/sessions/revoke-user", json={"user_id": uid}, headers=admin)
    assert r.status_code == 200
    assert tc.get("/api/auth/me", headers={"Authorization": f"Bearer {legacy}"}).status_code == 401
    # only administrators manage other people's sessions
    viewer = login(tc, "victor.viewer")
    assert tc.get("/api/admin/sessions", headers=viewer).status_code == 403


def test_revocation_reaches_another_process_within_refresh_window(app_client) -> None:
    """A second registry on the same database (= another API process) sees a revocation after its refresh."""
    app, tc = app_client
    demo = app.state.environments.demo
    other = SessionRegistry(demo.db, demo.tokens, demo.settings, "demo")
    h = login(tc, "hana.hr")
    claims = demo.tokens.claims(h["Authorization"].split()[1])
    assert other.allows(claims)
    demo.sessions.revoke(claims["jti"], by="test")
    other._loaded_at = time.monotonic()  # pretend the other process refreshed just before the revoke
    assert other.allows(claims)  # stale for at most CG_REVOCATION_REFRESH_SECONDS ...
    other._loaded_at -= demo.settings.revocation_refresh_seconds + 0.01
    assert not other.allows(claims)  # ... then revoked everywhere


def test_cutoff_covers_tokens_without_millisecond_issue_time(app_client) -> None:
    app, _ = app_client
    demo = app.state.environments.demo
    uid = _uid(demo, "jordan.agent")
    demo.sessions.revoke_user(uid, by="test")
    cutoff_s = demo.sessions._cutoffs[uid] // 1000
    # a pre-1.3 token (no jti, no iatm) from the cutoff's own second counts as issued at its start: refused
    assert not demo.sessions.allows({"sub": uid, "iat": cutoff_s})
    assert demo.sessions.allows({"sub": uid, "iat": cutoff_s + 1})
    assert not demo.sessions.allows({"sub": uid, "iat": cutoff_s + 1, "iatm": cutoff_s * 1000})


def test_prune_drops_long_expired_sessions(app_client) -> None:
    app, _ = app_client
    demo = app.state.environments.demo
    uid = _uid(demo, "sam.security")
    tok = demo.sessions.issue(uid, "demo", ttl_seconds=1)
    jti = demo.tokens.peek_claims(tok)["jti"]
    from datetime import UTC, datetime, timedelta

    from causalgate.db.models import AuthSession

    with demo.db.session() as s:
        s.get(AuthSession, jti).expires_at = datetime.now(UTC) - timedelta(days=30)
        s.commit()
    assert demo.sessions.prune(older_than_days=7) >= 1
    assert demo.sessions.get(jti) is None


# --------------------------------------------------------------------------- OIDC
def _oidc_app(tmp_path, idp: MockIdp, **kw):
    settings = make_settings(
        tmp_path,
        oidc_issuer=ISSUER,
        oidc_client_id="causalgate",
        oidc_redirect_uri=REDIRECT,
        oidc_allow_insecure_http=True,
        **kw,
    )
    app = create_app(settings, background=False)
    tc = TestClient(app)
    tc.__enter__()
    app.state.environments.live.oidc._transport = httpx.ASGITransport(app=idp.app())
    return app, tc


def _sign_in(tc: TestClient, idp: MockIdp, next_path: str = "/approvals") -> tuple[str, dict[str, str]]:
    """Drive the browser part of the flow. Returns (final fragment, parsed fragment)."""
    r = tc.get("/api/auth/oidc/login", params={"next": next_path}, follow_redirects=False)
    assert r.status_code == 302, r.text
    auth_url = urlsplit(r.headers["location"])
    assert f"{auth_url.scheme}://{auth_url.netloc}" == ISSUER
    q = {k: v[0] for k, v in parse_qs(auth_url.query).items()}
    assert q["code_challenge_method"] == "S256" and q["state"] and q["nonce"]
    idp_client = TestClient(idp.app())
    back = idp_client.get(f"/authorize?{auth_url.query}", follow_redirects=False)
    assert back.status_code == 302
    cb = urlsplit(back.headers["location"])
    done = tc.get(f"/api/auth/oidc/callback?{cb.query}", follow_redirects=False)
    assert done.status_code == 302 and "no-store" in done.headers["cache-control"]
    frag = urlsplit(done.headers["location"]).fragment
    return frag, {k: v[0] for k, v in parse_qs(frag).items()}


@pytest.fixture
def idp() -> MockIdp:
    return MockIdp(ISSUER, "causalgate", [REDIRECT], user="sam.security", amr=["pwd", "otp"])


def test_oidc_full_flow_issues_mfa_live_session(tmp_path, idp) -> None:
    _app, tc = _oidc_app(tmp_path, idp)
    assert tc.get("/api/auth/oidc/config").json() == {"enabled": True, "login_path": "/api/auth/oidc/login"}
    frag, f = _sign_in(tc, idp)
    assert "token" not in frag and f["next"] == "/approvals"  # no credential in any URL
    out = tc.post("/api/auth/oidc/complete", json={"code": f["code"]}).json()
    assert out["mfa"] is True and out["environment"] == "live"
    me = tc.get("/api/auth/me", headers={"Authorization": f"Bearer {out['token']}"}).json()
    assert me["environment"] == "live" and me["auth_method"] == "oidc" and me["mfa"] is True
    assert me["role"] == "security_analyst"  # role from CausalGate, not from the IdP
    # the completion code is single use
    assert tc.post("/api/auth/oidc/complete", json={"code": f["code"]}).status_code == 400
    # logout of an SSO session works like any other
    h = {"Authorization": f"Bearer {out['token']}"}
    assert tc.post("/api/auth/logout", headers=h).status_code == 200
    assert tc.get("/api/auth/me", headers=h).status_code == 401
    tc.__exit__(None, None, None)


def test_oidc_state_is_single_use_and_forged_state_refused(tmp_path, idp) -> None:
    _app, tc = _oidc_app(tmp_path, idp)
    r = tc.get("/api/auth/oidc/login", follow_redirects=False)
    q = parse_qs(urlsplit(r.headers["location"]).query)
    back = TestClient(idp.app()).get(f"/authorize?{urlsplit(r.headers['location']).query}", follow_redirects=False)
    cb = parse_qs(urlsplit(back.headers["location"]).query)
    forged = tc.get(
        "/api/auth/oidc/callback", params={"code": cb["code"][0], "state": "forged"}, follow_redirects=False
    )
    assert "error=" in forged.headers["location"]
    ok = tc.get(
        "/api/auth/oidc/callback", params={"code": cb["code"][0], "state": q["state"][0]}, follow_redirects=False
    )
    assert "code=" in urlsplit(ok.headers["location"]).fragment
    replay = tc.get(
        "/api/auth/oidc/callback", params={"code": cb["code"][0], "state": q["state"][0]}, follow_redirects=False
    )
    assert "error=" in replay.headers["location"]
    tc.__exit__(None, None, None)


@pytest.mark.parametrize(
    "tamper", ["wrong_iss", "wrong_aud", "expired", "alg_none", "hs256", "nonce", "other_key"]
)
def test_oidc_rejects_invalid_id_tokens(tmp_path, idp, tamper) -> None:
    idp.tamper = tamper
    _app, tc = _oidc_app(tmp_path, idp)
    _, f = _sign_in(tc, idp)
    assert "error" in f and "code" not in f, (tamper, f)
    tc.__exit__(None, None, None)


def test_oidc_unknown_kid_triggers_one_jwks_refresh_then_refuses(tmp_path, idp) -> None:
    idp.tamper = "unknown_kid"
    _app, tc = _oidc_app(tmp_path, idp)
    _, f = _sign_in(tc, idp)
    assert "unknown key" in f["error"]
    tc.__exit__(None, None, None)


def test_oidc_mfa_required_for_privileged_roles_and_unknown_users(tmp_path, idp) -> None:
    idp.amr = ["pwd"]  # password only
    _app, tc = _oidc_app(tmp_path, idp)
    _, f = _sign_in(tc, idp)
    assert "multi-factor" in f["error"]
    idp.user = "victor.viewer"  # viewers are not in CG_OIDC_REQUIRE_MFA_ROLES: password-only is accepted
    _, f = _sign_in(tc, idp)
    tok = tc.post("/api/auth/oidc/complete", json={"code": f["code"]}).json()
    assert tok["mfa"] is False
    idp.user = "nobody.unknown"
    _, f = _sign_in(tc, idp)
    assert "no active CausalGate account" in f["error"]
    tc.__exit__(None, None, None)


def test_approvals_require_mfa_session(tmp_path, idp) -> None:
    idp.user, idp.amr = "priya.approver", ["pwd", "hwk"]
    app, tc = _oidc_app(tmp_path, idp, approvals_require_mfa=True)
    live = app.state.environments.live
    uid = _uid(live, "priya.approver")
    no_mfa = {"Authorization": f"Bearer {live.sessions.issue(uid, 'operator')}"}
    r = tc.post("/api/approvals/ap_missing/decide", json={"decision": "approve"}, headers=no_mfa)
    assert r.status_code == 403 and "multi-factor" in r.json()["detail"]
    _, f = _sign_in(tc, idp)
    tok = tc.post("/api/auth/oidc/complete", json={"code": f["code"]}).json()["token"]
    r = tc.post(
        "/api/approvals/ap_missing/decide",
        json={"decision": "approve"},
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r.status_code != 403  # passes the MFA gate (then 404/422 for the missing approval)
    tc.__exit__(None, None, None)


def test_oidc_configuration_fails_closed(tmp_path) -> None:
    with pytest.raises(ValueError, match="https"):
        create_app(
            make_settings(
                tmp_path, oidc_issuer="http://idp.example", oidc_client_id="x", oidc_redirect_uri=REDIRECT
            ),
            background=False,
        )
    with pytest.raises(ValueError, match="must all be set"):
        create_app(make_settings(tmp_path, oidc_issuer="https://idp.example"), background=False)
    with pytest.raises(ValueError, match="MFA"):
        create_app(make_settings(tmp_path, approvals_require_mfa=True), background=False)


def test_next_path_cannot_redirect_off_site() -> None:
    for bad in ("https://evil.example", "//evil.example", "/\\evil", "javascript:alert(1)", None, ""):
        assert _safe_next(bad) == "/"
    assert _safe_next("/scenarios/x") == "/scenarios/x"


def test_oidc_disabled_by_default(app_client) -> None:
    _, tc = app_client
    assert tc.get("/api/auth/oidc/config").json()["enabled"] is False
    assert tc.get("/api/auth/oidc/login", follow_redirects=False).status_code == 404
    assert OidcClient(make_settings_stub()).enabled is False


def make_settings_stub():
    from causalgate.config import Settings

    return Settings(env="test")
