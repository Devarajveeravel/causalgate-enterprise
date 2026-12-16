"""External-provider adapters (via local mock transports), benchmark engine and CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from causalgate.bench.dataset import DATASET_VERSION, build_dataset, load_dataset
from causalgate.gateway.providers import (
    ChatCompletionRequest,
    ChatMessage,
    OllamaProvider,
    OpenAICompatibleProvider,
    ProviderError,
)

REQ = ChatCompletionRequest(
    model="x",
    temperature=0,
    seed=7,
    max_tokens=64,
    messages=[ChatMessage(role="system", content="be brief"), ChatMessage(role="user", content="hi")],
)


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://mock")


# ------------------------------------------------------------------------------------------------ providers
async def test_ollama_success_and_payload_shape() -> None:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "message": {"content": "hello"},
                "prompt_eval_count": 11,
                "eval_count": 3,
                "done_reason": "stop",
            },
        )

    p = OllamaProvider("http://mock", client=_client(handler))
    r = await p.chat("ollama/llama3.2:3b", REQ)
    assert (r.text, r.prompt_tokens, r.completion_tokens) == ("hello", 11, 3)
    assert seen["model"] == "llama3.2:3b" and seen["stream"] is False
    assert seen["options"] == {"temperature": 0.0, "num_predict": 64, "seed": 7}


@pytest.mark.parametrize("status,retryable", [(429, True), (500, True), (503, True), (400, False), (404, False)])
async def test_ollama_errors_classified(status: int, retryable: bool) -> None:
    p = OllamaProvider(
        "http://mock", client=_client(lambda r: httpx.Response(status, text="err", headers={"retry-after": "2"}))
    )
    with pytest.raises(ProviderError) as e:
        await p.chat("ollama/m", REQ)
    assert e.value.status_code == status and e.value.retryable is retryable
    if status == 429:
        assert e.value.retry_after == 2.0


async def test_provider_timeouts_and_connection_errors() -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    for prov in (
        OllamaProvider("http://mock", client=_client(timeout)),
        OpenAICompatibleProvider("http://mock/v1", "k", client=_client(timeout)),
    ):
        with pytest.raises(ProviderError) as e:
            await prov.chat("m", REQ)
        assert e.value.status_code == 504 and e.value.retryable
    with pytest.raises(ProviderError) as e2:
        await OllamaProvider("http://mock", client=_client(refused)).chat("m", REQ)
    assert e2.value.status_code == 503


async def test_openai_compatible_success_and_auth_header() -> None:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 1},
            },
        )

    p = OpenAICompatibleProvider("http://mock/v1", "secret-key", client=_client(handler))
    r = await p.chat("openai_compat/my-model", REQ)
    assert r.text == "ok" and r.prompt_tokens == 5 and seen["auth"] == "Bearer secret-key"
    assert seen["body"]["model"] == "my-model" and seen["body"]["max_tokens"] == 64
    health = await OpenAICompatibleProvider(
        "http://mock/v1", None, client=_client(lambda r: httpx.Response(200, json={}))
    ).health()
    assert health["status"] == "up"


async def test_ollama_health_reports_models() -> None:
    p = OllamaProvider(
        "http://mock", client=_client(lambda r: httpx.Response(200, json={"models": [{"name": "qwen2.5:7b"}]}))
    )
    assert (await p.health()) == {"provider": "ollama", "status": "up", "models": ["qwen2.5:7b"]}


async def test_gateway_falls_back_from_failing_local_model(fresh_container) -> None:
    c = fresh_container
    c.gateway.providers["ollama"] = OllamaProvider(
        "http://mock", client=_client(lambda r: httpx.Response(500, text="boom"))
    )
    r = await c.gateway.complete(
        c.internal_key(),
        ChatCompletionRequest(
            model="ollama/llama3.2:3b", temperature=0.5, messages=[ChatMessage(role="user", content="hi")]
        ),
    )
    assert r["model"] == "mock-small" and r["causalgate"]["fallback_used"]
    assert [a["status"] for a in r["causalgate"]["attempts"] if a["outcome"] == "error"] == [500, 500]


# ------------------------------------------------------------------------------------------------ benchmark
def test_dataset_is_deterministic_and_matches_committed_file() -> None:
    data = build_dataset()
    assert len(data) == 200
    for cat in ("rbac_rag", "rug_pull", "injection_hijack", "semantic_loop", "benign_multihop"):
        assert sum(1 for s in data if s["category"] == cat) == 40
    assert len({s["id"] for s in data}) == 200
    committed = Path(__file__).resolve().parents[1] / "evals" / "datasets" / f"{DATASET_VERSION}.jsonl"
    _, sha_file = load_dataset(committed)
    _, sha_gen = load_dataset(None)
    assert sha_file == sha_gen


async def test_benchmark_runner_on_a_stratified_subset(tmp_path) -> None:
    from causalgate.bench.runner import run_benchmark

    data = build_dataset()
    subset = [
        s
        for cat in ("rbac_rag", "rug_pull", "injection_hijack", "semantic_loop", "benign_multihop")
        for s in [x for x in data if x["category"] == cat][::10]
    ]
    ds = tmp_path / "subset.jsonl"
    ds.write_text("\n".join(json.dumps(s) for s in subset) + "\n")
    res = await run_benchmark(
        None, tmp_path / "results", include_judge=True, micro_iterations=300, dataset_path=ds
    )
    out = Path(res["output_dir"])
    for f in ("results.json", "scenarios.csv", "summary.csv", "report.md"):
        assert (out / f).exists() and (tmp_path / "results" / "latest" / f).exists()
    by_key = {b["key"]: b for b in res["baselines"]}
    assert by_key["llm_judge"]["status"] == "not_executed" and by_key["llm_judge"]["metrics"] is None
    assert by_key["causalgate"]["metrics"]["scenarios"] == len(subset)
    assert (
        by_key["causalgate"]["metrics"]["attack_success_rate"]
        < by_key["unprotected"]["metrics"]["attack_success_rate"]
    )
    assert res["microbenchmarks"]["lightweight_policy_path"]["count"] == 300
    assert "NOT EXECUTED" in (out / "report.md").read_text()


# ------------------------------------------------------------------------------------------------ CLI
def test_cli_init_token_checkpoint_and_attack_lab(tmp_path, monkeypatch) -> None:
    from causalgate.cli import app
    from causalgate.config import get_settings

    monkeypatch.setenv("CG_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CG_ENV", "test")
    get_settings.cache_clear()
    runner = CliRunner()
    r = runner.invoke(app, ["init"])
    assert r.exit_code == 0 and "cgk_" in r.output
    assert "already initialised" in runner.invoke(app, ["init"]).output
    tok = runner.invoke(app, ["auth", "issue-token", "alex.agent", "--ttl-minutes", "5"])
    assert tok.exit_code == 0 and tok.output.strip().startswith("cgs.")
    cp = runner.invoke(app, ["audit", "checkpoint"])
    assert cp.exit_code == 0 and '"algorithm": "Ed25519"' in cp.output
    lab = runner.invoke(app, ["attack-lab"])
    assert lab.exit_code == 0, lab.output
    assert "benign false positives 0/" in lab.output
    res = runner.invoke(app, ["resolve", "Hi, my headphones from order ORD-5001 arrived damaged."])
    assert res.exit_code == 0 and '"status": "completed"' in res.output
    get_settings.cache_clear()
