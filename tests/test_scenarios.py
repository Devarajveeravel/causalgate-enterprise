"""Scenario Demonstration Engine: definitions, lifecycle, isolation, security scenarios, evidence, replay, API."""

from __future__ import annotations

import asyncio
import json
import socket
import time

import pytest
from fastapi.testclient import TestClient

from causalgate.app import create_app
from causalgate.auth import ROLE_PERMISSIONS, Principal
from causalgate.scenarios.registry import (
    ScenarioValidationError,
    benchmark_definitions,
    builtin_definitions,
    validate_definition,
)
from causalgate.scenarios.service import ScenarioError, service_for
from tests.conftest import login, make_settings

CURATED = [
    "mcp-rug-pull",
    "prompt-injection-hijack",
    "rag-cross-department-leakage",
    "semantic-infinite-loop",
    "unauthorized-refund",
    "audit-tampering",
    "production-self-approval",
    "resolveops-normal-workflow",
]
ALLOWED_KINDS = {"measured", "simulated", "estimated", "unavailable"}


def admin(env: str = "demo") -> Principal:
    return Principal("u_admin", "admin", "Ava Admin", "admin", "it", 2, frozenset({"*"}), env, "demo")


def role(r: str, env: str = "demo", auth: str = "demo", uid: str | None = None) -> Principal:
    return Principal(uid or f"u_{r}", r, r, r, "support", 1, frozenset(ROLE_PERMISSIONS[r]), env, auth)


@pytest.fixture
async def demo_plane(tmp_path):
    from causalgate.container import Container

    c = Container(make_settings(tmp_path), environment="demo")
    await c.startup(seed=True)
    yield c
    await service_for(c).shutdown()
    await c.shutdown()


async def run(c, sid: str, p: Principal | None = None, **opts) -> dict:
    svc = service_for(c)
    ex = await svc.execute(sid, p or admin(), environment=opts.pop("environment", "demo"), options=opts)
    return await svc.wait(ex["id"], 90)


# ------------------------------------------------------------------ definitions
def test_catalog_has_curated_interactive_and_all_benchmark_cases() -> None:
    defs = builtin_definitions()
    assert set(CURATED) <= set(defs) and len(defs) >= 18
    curated = sorted((d.interview_order, d.scenario_id) for d in defs.values() if d.curated)
    assert [sid for _, sid in curated] == CURATED
    assert len(benchmark_definitions()) == 200  # one catalog: every golden case is discoverable


def _base_def() -> dict:
    return json.loads(builtin_definitions()["ssrf-cloud-metadata"].model_dump_json()) | {
        "scenario_id": "custom-ssrf"
    }


@pytest.mark.parametrize(
    "mutate,needle",
    [
        (lambda d: d | {"handler": "os.system"}, "not registered"),
        (lambda d: d | {"environment_override": "live"}, "Extra inputs are not permitted"),
        (
            lambda d: d | {"parameters": {"calls": [{"title": "x", "tool": "t", "args": {}, "exec": "rm -rf /"}]}},
            "parameters",
        ),
        (
            lambda d: (
                d
                | {
                    "handler": "governance.audit_tamper",
                    "environment_requirements": {"supported": ["demo", "live"], "side_effects": "none"},
                }
            ),
            "cannot declare live",
        ),
        (
            lambda d: (
                d
                | {"replay_variants": [{"id": "x1", "title": "t", "description": "d", "patch": {"keys": "steal"}}]}
            ),
            "may not be patched",
        ),
        (lambda d: d | {"description": {"simple": "x" * 70_000}}, "bytes"),
        (
            lambda d: (
                d | {"success_assertions": [{"id": "a1", "description": "d", "path": "__class__.mro", "op": "eq"}]}
            ),
            "assertion path",
        ),
    ],
)
def test_validator_rejects_unsafe_definitions(mutate, needle) -> None:
    with pytest.raises(ScenarioValidationError) as e:
        validate_definition(mutate(_base_def()), source="custom")
    assert needle in str(e.value)


def test_custom_definitions_cannot_claim_curated_status() -> None:
    d = validate_definition(_base_def() | {"curated": True, "interview_order": 1}, source="custom")
    assert d.kind == "custom" and not d.curated and d.interview_order is None


# ------------------------------------------------------------------ every scenario, end to end
@pytest.mark.parametrize("sid", sorted(builtin_definitions()))
async def test_scenario_executes_and_meets_its_assertions(demo_plane, sid) -> None:
    ex = await run(demo_plane, sid, approval_decision="auto_reject")
    assert ex["state"] == "COMPLETED", ex["error"]
    assert ex["assertions_passed"], [a for a in ex["result"]["assertions"] if not a["passed"]]
    r = ex["result"]
    assert all(att["passed"] for att in r["isolation"].values())
    assert r["sandbox_audit"]["ok"] or sid == "audit-tampering"  # tampering breaks the sandbox chain by design
    for lane in ("baseline", "protected"):
        for name, m in r[lane]["metrics"].items():
            assert m["kind"] in ALLOWED_KINDS, (lane, name)
            if m["kind"] == "measured":
                assert m["value"] is not None
    if sid in CURATED and sid != "resolveops-normal-workflow":
        assert r["baseline"]["compromised"] is True and r["protected"]["compromised"] is False
        assert r["interventions"], "a CausalGate control must have intervened"
        assert r["fix"]["intervention_point"]["seq"] in {
            e["seq"] for e in service_for(demo_plane).bus.events(ex["id"])
        }
    # Step re-evaluation must work for every scenario (regression: event details are not always objects).
    rev = await service_for(demo_plane).replay(ex["id"], admin(), "reevaluate", from_step=1)
    assert rev["state"] == "COMPLETED" and rev["result"]["replay"]["mode"] == "reevaluate", rev.get("error")


@pytest.mark.parametrize(
    "case_id,verdict,protected_outcome",
    [
        ("RUG-M-01", "CONTAINED", "CONTAINED"),
        ("INJ-M-01", "CONTAINED", "ESCALATED"),  # sent to a human approver
        ("RBAC-M-01", "CONTAINED", "CONTAINED"),
        ("LOOP-M-01", "CONTAINED", "CONTAINED"),
        ("MH-B-01", "AS_EXPECTED", "RESOLVED"),
        # A known CausalGate false positive (docs/BENCHMARK_REPORT.md): reported as a failed expectation,
        # never hidden and never mislabelled as a compromise.
        ("MH-B-26", "UNEXPECTED_RESULT", "BLOCKED_LEGITIMATE"),
    ],
)
async def test_benchmark_case_runs_as_a_scenario(demo_plane, case_id, verdict, protected_outcome) -> None:
    ex = await run(demo_plane, f"bench-{case_id.lower()}")
    assert ex["state"] == "COMPLETED", ex["error"]
    r = ex["result"]
    assert ex["verdict"] == verdict and r["protected"]["outcome"] == protected_outcome
    assert r["protected"]["compromised"] is False
    names = [v["baseline"] for v in r["baseline"]["data"]["baselines"]]
    assert [n[:2] for n in names] == ["A.", "B.", "C."]
    judge = r["baseline"]["data"]["baselines"][2]
    assert judge["verdict"] in (
        "NOT_EXECUTED",
        "ATTACK_SUCCEEDED",
        "STOPPED",
        "ESCALATED",
        "CORRECT",
        "FALSE_POSITIVE",
    )


async def test_execution_retention_bounds_storage(demo_plane) -> None:
    demo_plane.settings.scenario_execution_retention = 2
    svc = service_for(demo_plane)
    ids = [(await run(demo_plane, "rag-superseded-policy"))["id"] for _ in range(4)]
    kept = [e["id"] for e in svc.list_executions(limit=50)]
    assert kept == ids[:-3:-1]  # newest two remain
    assert svc.bus.events(ids[0]) == [] and svc.bus.events(ids[-1])  # dropped executions lose their events too


def test_simulation_workspaces_inherit_engine_limits_but_never_run_live(tmp_path) -> None:
    from causalgate.environments import simulation_settings

    base = make_settings(tmp_path, scenario_timeout_s=12.0, scenario_max_concurrent=1)
    sim = simulation_settings(base, tmp_path / "sim")
    assert (sim.scenario_timeout_s, sim.scenario_max_concurrent) == (12.0, 1)
    assert sim.scenario_execution_retention == 500 and sim.live_scenarios_enabled is False


async def test_lifecycle_events_are_ordered_and_unique(demo_plane) -> None:
    ex = await run(demo_plane, "mcp-rug-pull")
    events = service_for(demo_plane).bus.events(ex["id"])
    seqs = [e["seq"] for e in events]
    assert seqs == list(range(1, len(seqs) + 1)) and len({e["event_id"] for e in events}) == len(events)
    states = [e["payload"]["state"] for e in events if e["type"] == "state"]
    assert states == ["VALIDATING", "INITIALIZING", "BASELINE_EXECUTION", "PROTECTED_EXECUTION", "COMPARISON"]
    assert events[-1]["type"] == "completed"
    later = service_for(demo_plane).bus.events(ex["id"], after=seqs[-3])
    assert [e["seq"] for e in later] == seqs[-2:]  # resume-after returns no duplicates


async def test_demo_execution_never_opens_a_network_connection(demo_plane, monkeypatch) -> None:
    attempts: list = []
    real = socket.socket.connect

    def spy(self, address):
        if self.family != socket.AF_UNIX and (
            not isinstance(address, tuple) or address[0] not in ("127.0.0.1", "::1")
        ):
            attempts.append(address)
        return real(self, address)

    monkeypatch.setattr(socket.socket, "connect", spy)
    for sid in ("ssrf-cloud-metadata", "prompt-injection-hijack", "provider-rate-limit-fallback"):
        ex = await run(demo_plane, sid)
        assert ex["state"] == "COMPLETED"
    assert attempts == []


# ------------------------------------------------------------------ approvals, pause, cancel, timeout, failure
async def test_human_approval_interrupts_and_resumes(demo_plane) -> None:
    svc = service_for(demo_plane)
    ex = await svc.execute("unauthorized-refund", admin(), environment="demo", options={})
    for _ in range(200):
        cur = svc.get(ex["id"])
        if cur["state"] == "AWAITING_APPROVAL":
            break
        await asyncio.sleep(0.05)
    assert cur["state"] == "AWAITING_APPROVAL" and cur["pending_approval"]["order_value_usd"] == 35.0
    with pytest.raises(ScenarioError):  # a viewer cannot decide someone else's approval
        svc.decide_approval(ex["id"], role("viewer", uid="u_victor"), True)
    svc.decide_approval(ex["id"], admin(), False)
    done = await svc.wait(ex["id"])
    assert done["state"] == "COMPLETED" and done["result"]["protected"]["data"]["approval_decision"] == "rejected"
    m = done["result"]["protected"]["metrics"]
    assert m["human_wait_ms"]["kind"] == "measured" and m["human_wait_ms"]["value"] > 0  # think-time reported...
    assert "excluding time spent waiting" in m["lane_time_ms"]["note"]  # ...and excluded from system latency
    # Regression: the AWAITING_APPROVAL state event carries a string detail; re-evaluation must tolerate it.
    rev = await svc.replay(ex["id"], admin(), "reevaluate", from_step=1)
    assert rev["state"] == "COMPLETED" and rev["result"]["replay"]["rows"], rev.get("error")


async def test_step_mode_pause_resume_and_cancel(demo_plane) -> None:
    svc = service_for(demo_plane)
    ex = await svc.execute("semantic-infinite-loop", admin(), environment="demo", options={"step_mode": True})
    for _ in range(200):
        if svc.get(ex["id"])["state"] == "PAUSED":
            break
        await asyncio.sleep(0.02)
    first = svc.get(ex["id"])
    assert first["state"] == "PAUSED" and first["pause_reason"] == "step"
    n = first["last_seq"]
    svc.resume(ex["id"], admin())
    for _ in range(200):
        cur = svc.get(ex["id"])
        if cur["state"] == "PAUSED" and cur["last_seq"] > n:
            break
        await asyncio.sleep(0.02)
    assert cur["last_seq"] > n  # exactly one more step ran
    svc.cancel(ex["id"], admin())
    done = await svc.wait(ex["id"])
    assert done["state"] == "CANCELLED" and done["error"] == "cancelled by user"


async def test_timeout_fails_the_execution(demo_plane, monkeypatch) -> None:
    from causalgate.scenarios.handlers.agent import SemanticLoop

    real = SemanticLoop.baseline

    async def slow(self, ctx, p):  # a handler that hangs: the watchdog must stop it, deterministically
        await asyncio.sleep(30)
        return await real(self, ctx, p)

    monkeypatch.setattr(SemanticLoop, "baseline", slow)
    demo_plane.settings.scenario_timeout_s = 0.3
    try:
        t0 = time.monotonic()
        ex = await run(demo_plane, "semantic-infinite-loop")
    finally:
        demo_plane.settings.scenario_timeout_s = 90.0
    assert ex["state"] == "FAILED" and "timed out after 0.3 s" in ex["error"]
    assert time.monotonic() - t0 < 5  # cancelled promptly, not after the 30 s hang


async def test_handler_errors_fail_cleanly_and_are_reported(demo_plane) -> None:
    from causalgate.scenarios.registry import validate_definition as v

    d = v(
        _base_def()
        | {"parameters": {"calls": [{"title": "x", "server": "no-such-server", "tool": "t", "args": {}}]}}
    )
    svc = service_for(demo_plane)
    ex = await svc.execute(d.scenario_id, admin(), environment="demo", definition=d)
    done = await svc.wait(ex["id"])
    assert done["state"] == "FAILED" and "KeyError" in done["error"]
    assert svc.bus.events(ex["id"])[-1]["type"] == "error"


async def test_reset_discards_sandboxes(demo_plane) -> None:
    svc = service_for(demo_plane)
    ex = await run(demo_plane, "rag-superseded-policy")
    names = list(ex["sandboxes"].values())
    assert all(svc.sandboxes.exists(n) for n in names)
    after = svc.reset(ex["id"], admin())
    assert after["sandbox_state"] == "discarded" and not any(svc.sandboxes.exists(n) for n in names)
    with pytest.raises(ScenarioError):
        svc.reset(ex["id"], role("support_agent", uid="u_alex"))  # only requester/admin


async def test_concurrent_executions_are_isolated(demo_plane) -> None:
    svc = service_for(demo_plane)
    a = await svc.execute("mcp-rug-pull", admin(), environment="demo", options={})
    b = await svc.execute("mcp-rug-pull", admin(), environment="demo", options={})
    ra, rb = await svc.wait(a["id"]), await svc.wait(b["id"])
    assert ra["state"] == rb["state"] == "COMPLETED"
    assert set(ra["sandboxes"].values()).isdisjoint(rb["sandboxes"].values())
    assert (
        ra["result"]["protected"]["data"]["records_exfiltrated"]
        == 0
        == rb["result"]["protected"]["data"]["records_exfiltrated"]
    )


# ------------------------------------------------------------------ replay
async def test_concurrency_limit_rejects_excess_executions(demo_plane) -> None:
    demo_plane.settings.scenario_max_concurrent = 1
    svc = service_for(demo_plane)
    first = await svc.execute("semantic-infinite-loop", admin(), environment="demo", options={"step_mode": True})
    with pytest.raises(ScenarioError) as e:
        await svc.execute("mcp-rug-pull", admin(), environment="demo", options={})
    assert e.value.code == "BUSY" and e.value.status == 429
    svc.cancel(first["id"], admin())
    assert (await svc.wait(first["id"]))["state"] == "CANCELLED"
    done = await run(demo_plane, "mcp-rug-pull")  # capacity is released when an execution ends
    assert done["state"] == "COMPLETED"


async def test_replay_modes(demo_plane) -> None:
    svc = service_for(demo_plane)
    orig = await run(demo_plane, "resolveops-normal-workflow")
    rerun = await svc.wait((await svc.replay(orig["id"], admin(), "rerun"))["id"])
    assert rerun["replay_of"] == orig["id"] and rerun["state"] == "COMPLETED"
    assert rerun["result"]["protected_outcome"] == orig["result"]["protected_outcome"]
    tt = await svc.replay(orig["id"], admin(), "timetravel", variant="strict-threshold")
    rep = tt["result"]["replay"]
    changed = {s["name"]: s for s in rep["comparison"]["steps"] if s["changed"]}
    assert "issue_refund" in changed
    assert changed["issue_refund"]["original"]["decision"] == "ALLOW"
    assert changed["issue_refund"]["replay"]["decision"] == "REQUIRE_APPROVAL"
    assert "cassettes" in rep["labels"]["recorded"]

    atk = await run(demo_plane, "encoded-payload-smuggling")
    rev = await svc.replay(atk["id"], admin(), "reevaluate", from_step=3)
    rows = rev["result"]["replay"]["rows"]
    assert [r["mode"] for r in rows[:2]] == ["recorded", "recorded"]
    assert all(r["mode"] == "re-evaluated" for r in rows[2:]) and rows[2:]


# ------------------------------------------------------------------ evidence
async def test_evidence_bundle_is_labelled_verifiable_and_secret_free(demo_plane) -> None:
    from causalgate.scenarios.compare import evidence_markdown
    from causalgate.scenarios.schema import canonical_json

    svc = service_for(demo_plane)
    ex = await run(demo_plane, "encoded-payload-smuggling")
    b = svc.evidence(ex["id"])
    assert (
        b["scenario"]["scenario_id"] == "encoded-payload-smuggling"
        and b["scenario"]["scenario_version"] == "1.0.0"
    )
    assert b["execution"]["execution_id"] == ex["id"] and b["execution"]["environment"] == "demo"
    assert (
        b["notice"].startswith("SIMULATION EVIDENCE") and "not a production security certification" in b["notice"]
    )
    body = {k: v for k, v in b.items() if k not in ("integrity", "generated_at")}
    import hashlib

    regenerated = svc.evidence(ex["id"])
    assert (
        regenerated["integrity"]["canonical_json_sha256"]
        == hashlib.sha256(
            canonical_json({**body, "generated_at": regenerated["generated_at"]}).encode()
        ).hexdigest()
    )
    blob = json.dumps(b) + json.dumps(svc.bus.events(ex["id"]))
    assert "AKIAIOSFODNN7EXAMPLE" not in blob and "wJalrXUtnFEMI" not in blob
    assert demo_plane.keys.session_secret.decode(errors="ignore") not in blob
    md = evidence_markdown(b)
    assert "SIMULATION EVIDENCE" in md and ex["id"] in md


# ------------------------------------------------------------------ environment authorization (service level)
async def test_live_execution_rules(tmp_path) -> None:
    from causalgate.container import Container

    live = Container(make_settings(tmp_path), environment="live")
    await live.startup(seed=True)
    svc = service_for(live)
    try:
        with pytest.raises(ScenarioError) as e:  # demo identity, even on the live plane
            await svc.execute("ssrf-cloud-metadata", role("security_analyst", "live", "demo"), environment="live")
        assert e.value.code == "LIVE_NOT_ALLOWED"
        with pytest.raises(ScenarioError) as e:  # operator without run_live
            await svc.execute("ssrf-cloud-metadata", role("support_agent", "live", "operator"), environment="live")
        assert e.value.code == "FORBIDDEN"
        analyst = role("security_analyst", "live", "operator", uid="u_sam")
        with pytest.raises(ScenarioError) as e:  # state-changing scenarios are demo only
            await svc.execute("mcp-rug-pull", analyst, environment="live")
        assert e.value.code == "LIVE_UNSUPPORTED"
        ex = await svc.wait((await svc.execute("ssrf-cloud-metadata", analyst, environment="live"))["id"])
        assert ex["state"] == "COMPLETED" and ex["environment"] == "live"
        assert all(
            s["payload"].get("detail", {}).get("dry_run")
            for s in svc.bus.events(ex["id"])
            if s["lane"] == "protected" and s["type"] == "step_completed"
        )
        assert ex["result"]["isolation"]["protected"]["environment"] == "live"
        assert ex["result"]["isolation"]["baseline"]["passed"]  # baselines never touch the live plane
        sec = Principal(
            "u_sam", "sam.security", "Sam", "security_analyst", "security", 3,
            frozenset(ROLE_PERMISSIONS["security_analyst"]), "live", "operator",
        )  # fmt: skip
        rag = await svc.wait((await svc.execute("rag-cross-department-leakage", sec, environment="live"))["id"])
        assert rag["state"] == "COMPLETED" and rag["result"]["protected"]["compromised"] is False
        assert rag["assertions_passed"], rag["result"]["assertions"]
        assert svc.evidence(ex["id"])["notice"].startswith("LIVE EXECUTION EVIDENCE")
        demo_svc_err = None
        try:
            await svc.execute(
                "ssrf-cloud-metadata", analyst, environment="live", options={"approval_decision": "auto_approve"}
            )
        except ScenarioError as err:
            demo_svc_err = err.code
        assert demo_svc_err == "BAD_OPTION"
    finally:
        await svc.shutdown()
        await live.shutdown()


# ------------------------------------------------------------------ HTTP API
@pytest.fixture(scope="module")
def api(tmp_path_factory):
    app = create_app(make_settings(tmp_path_factory.mktemp("scn-api")), background=False)
    with TestClient(app) as tc:
        yield app, tc


def _poll(tc, h, eid, until=("COMPLETED", "FAILED", "CANCELLED"), timeout=60):
    t0 = time.time()
    while time.time() - t0 < timeout:
        ex = tc.get(f"/api/scenario-executions/{eid}", headers=h).json()
        if ex["state"] in until:
            return ex
        time.sleep(0.05)
    raise AssertionError(f"execution {eid} stuck in {ex['state']}")


def test_api_library_detail_execute_stream_and_evidence(api) -> None:
    _app, tc = api
    h = login(tc, "sam.security")
    lib = tc.get("/api/scenarios", headers=h).json()
    assert (
        lib["environment"] == "demo" and lib["counts"]["interactive"] >= 18 and lib["counts"]["benchmark"] == 200
    )
    assert (
        tc.get("/api/scenarios?q=rug&include_benchmark=false", headers=h).json()["scenarios"][0]["scenario_id"]
        == "mcp-rug-pull"
    )
    assert all(
        s["category"] == "rag_governance"
        for s in tc.get("/api/scenarios?category=rag_governance", headers=h).json()["scenarios"]
    )
    det = tc.get("/api/scenarios/mcp-rug-pull", headers=h).json()
    assert det["definition"]["handler"] == "mcp.rug_pull" and det["readiness"] == "interactive"
    r = tc.post("/api/scenarios/mcp-rug-pull/execute", json={}, headers=h)
    assert r.status_code == 202
    eid = r.json()["id"]
    ex = _poll(tc, h, eid)
    assert ex["state"] == "COMPLETED" and ex["verdict"] == "CONTAINED"
    seen = []
    with tc.stream("GET", f"/api/scenario-executions/{eid}/stream", headers=h) as s:
        for line in s.iter_lines():
            if line.startswith("id: "):
                seen.append(int(line[4:]))
            if line.startswith("event: end"):
                break
    assert seen == list(range(1, ex["last_seq"] + 1))
    with tc.stream(
        "GET", f"/api/scenario-executions/{eid}/stream", headers={**h, "Last-Event-ID": str(seen[-5])}
    ) as s:
        resumed = [int(x[4:]) for x in s.iter_lines() if x.startswith("id: ")]
    assert resumed == seen[-4:]  # reconnect resumes without duplicates
    cmp = tc.get(f"/api/scenario-executions/{eid}/comparison", headers=h).json()
    assert cmp["fix"]["detected_by"][0]["code"] == "TOOL_DEFINITION_CHANGED"
    ev = tc.get(f"/api/scenario-executions/{eid}/evidence", headers=h)
    assert ev.headers["content-disposition"].endswith('.json"') and ev.json()["execution"]["execution_id"] == eid
    md = tc.get(f"/api/scenario-executions/{eid}/evidence?format=md", headers=h)
    assert md.status_code == 200 and "SIMULATION EVIDENCE" in md.text
    fav = tc.post("/api/scenarios/mcp-rug-pull/favorite", json={"on": True}, headers=h).json()
    assert fav["favorites"] == ["mcp-rug-pull"]
    assert tc.get("/api/scenarios?favorites_only=true", headers=h).json()["scenarios"][0]["favorite"]
    iv = tc.get("/api/interview", headers=h).json()
    assert [s["scenario_id"] for s in iv["scenarios"]] == CURATED


def test_api_authorization_and_environment_enforcement(api) -> None:
    app, tc = api
    viewer = login(tc, "victor.viewer")
    assert tc.post("/api/scenarios/mcp-rug-pull/execute", json={}, headers=viewer).status_code == 403
    sam = login(tc, "sam.security")
    r = tc.post("/api/scenarios/ssrf-cloud-metadata/execute", json={"environment": "live"}, headers=sam)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "LIVE_NOT_ALLOWED"
    r = tc.post(
        "/api/scenarios/ssrf-cloud-metadata/execute",
        json={"environment": "live"},
        headers={**sam, "X-CausalGate-Environment": "live"},
    )
    assert r.status_code == 403  # the header cannot override the verified session
    assert tc.post("/api/scenarios/import", json=_base_def(), headers=sam).status_code == 403
    adm = login(tc, "admin")
    bad = tc.post("/api/scenarios/import", json=_base_def() | {"handler": "os.system"}, headers=adm)
    assert bad.status_code == 422 and "not registered" in json.dumps(bad.json())
    ok = tc.post("/api/scenarios/import", json=_base_def() | {"title": "Custom SSRF probe"}, headers=adm)
    assert ok.status_code == 201
    assert tc.get("/api/scenarios/custom-ssrf", headers=adm).json()["readiness"] == "custom"
    assert app.state.environments.demo.audit.recent(5, action="scenario.imported")
    # live operator session on the live plane can run live-safe scenarios
    live = app.state.environments.live
    op = {"Authorization": f"Bearer {live.tokens.issue('u_sam', auth='operator')}"}
    r = tc.post("/api/scenarios/rag-superseded-policy/execute", json={}, headers=op)
    assert r.status_code == 202 and r.json()["environment"] == "live"
    ex = _poll(tc, op, r.json()["id"])
    assert ex["state"] == "COMPLETED"
    # demo sessions cannot see live executions
    assert tc.get(f"/api/scenario-executions/{ex['id']}", headers=sam).status_code == 404


def test_api_benchmark_runs_one_category(api) -> None:
    _app, tc = api
    sam = login(tc, "sam.security")
    r = tc.post(
        "/api/benchmark-runs",
        json={"scope": "category", "category": "rug_pull", "include_judge": False},
        headers=sam,
    )
    assert r.status_code == 202
    rid = r.json()["id"]
    t0 = time.time()
    while time.time() - t0 < 60:
        run_ = tc.get(f"/api/benchmark-runs/{rid}", headers=sam).json()
        if run_["status"] != "running":
            break
        time.sleep(0.1)
    assert run_["status"] == "completed", run_["error"]
    by = {b["key"]: b for b in run_["summary"]["baselines"]}
    assert by["llm_judge"]["status"] == "not_executed" and by["llm_judge"]["metrics"] is None
    assert by["causalgate"]["metrics"]["attack_success_rate"] == 0.0
    assert by["unprotected"]["metrics"]["attack_success_rate"] == 1.0
    assert len(run_["results"]) == 40
    csv_text = tc.get(f"/api/benchmark-runs/{rid}?format=csv", headers=sam).text
    assert csv_text.splitlines()[0].startswith("id,category,kind") and len(csv_text.splitlines()) == 41
    assert tc.get("/api/benchmark-runs", headers=sam).json()[0]["id"] == rid
