"""Model providers behind a common async interface: deterministic mock, Ollama and any OpenAI-compatible API."""

from __future__ import annotations

import asyncio
import hashlib
import math
import re
import time
from abc import ABC, abstractmethod
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field, field_validator


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool", "developer"]
    content: str = ""
    name: str | None = None

    @field_validator("content", mode="before")
    @classmethod
    def _flatten(cls, v: Any) -> str:
        if v is None:
            return ""
        if isinstance(v, list):  # OpenAI content parts
            return "\n".join(str(p.get("text", "")) for p in v if isinstance(p, dict))
        return str(v)


class ChatCompletionRequest(BaseModel):
    model: str = "auto"
    messages: list[ChatMessage] = Field(min_length=1, max_length=256)
    temperature: float = Field(default=1.0, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, ge=1, le=32768)
    top_p: float | None = Field(default=None, ge=0.0, le=1.0)
    seed: int | None = None
    user: str | None = None
    stream: bool = False
    metadata: dict[str, Any] | None = None


@dataclass
class ProviderResult:
    text: str
    prompt_tokens: int
    completion_tokens: int
    finish_reason: str
    latency_ms: float
    model: str


class ProviderError(Exception):
    def __init__(
        self, provider: str, status_code: int, message: str, retryable: bool, retry_after: float | None = None
    ):
        super().__init__(f"{provider}: {status_code} {message}")
        self.provider = provider
        self.status_code = status_code
        self.message = message
        self.retryable = retryable
        self.retry_after = retry_after


_TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)


def estimate_tokens(text: str) -> int:
    """Heuristic token estimate (~1.3 tokens per word piece). Used only when a provider does not report usage."""
    return max(1, math.ceil(len(_TOKEN_RE.findall(text)) * 1.3))


class Provider(ABC):
    name: str

    @abstractmethod
    async def chat(self, model: str, req: ChatCompletionRequest) -> ProviderResult: ...

    async def health(self) -> dict[str, Any]:
        return {"provider": self.name, "status": "unknown"}

    async def aclose(self) -> None:  # noqa: B027 - optional hook
        pass


DRAFT_RE = re.compile(r"<<DRAFT>>(.*?)<</DRAFT>>", re.S)


class MockProvider(Provider):
    """Deterministic offline provider used by default, in tests and in benchmarks.

    Fault injection: model names ``mock-down*`` always return 503, ``mock-flaky-429*`` always return 429 and
    ``mock-timeout*`` sleep past the timeout; ``inject_faults(model, [status,...])`` queues one-shot failures.
    If the prompt carries a ``<<DRAFT>>...<</DRAFT>>`` block (used by ResolveOps) the draft is returned verbatim, so
    workflows are reproducible without a real model. ``latency_ms`` simulates network latency and is reported as
    such - it is never presented as a real model measurement.
    """

    name = "mock"

    def __init__(self, latency_ms: int = 0):
        self.latency_ms = latency_ms
        self._faults: dict[str, deque[int]] = defaultdict(deque)
        self.calls: dict[str, int] = defaultdict(int)

    def inject_faults(self, model: str, statuses: list[int]) -> None:
        self._faults[model].extend(statuses)

    def clear_faults(self) -> None:
        self._faults.clear()

    def pending_faults(self) -> dict[str, list[int]]:
        return {k: list(v) for k, v in self._faults.items() if v}

    async def chat(self, model: str, req: ChatCompletionRequest) -> ProviderResult:
        t0 = time.perf_counter()
        self.calls[model] += 1
        if self._faults.get(model):
            status = self._faults[model].popleft()
            raise ProviderError(
                self.name,
                status,
                "injected fault",
                retryable=status == 429 or status >= 500,
                retry_after=0.01 if status == 429 else None,
            )
        if model.startswith("mock-down"):
            raise ProviderError(self.name, 503, "service unavailable", retryable=True)
        if model.startswith("mock-flaky-429"):
            raise ProviderError(self.name, 429, "rate limited", retryable=True, retry_after=0.01)
        if model.startswith("mock-timeout"):
            await asyncio.sleep(120)
        if self.latency_ms:
            await asyncio.sleep(self.latency_ms / 1000)
        prompt = "\n".join(m.content for m in req.messages)
        draft = DRAFT_RE.search(prompt)
        if draft:
            text = draft.group(1).strip()
        else:
            last_user = next((m.content for m in reversed(req.messages) if m.role == "user"), "")
            digest = hashlib.sha256(f"{model}|{prompt}|{req.seed}".encode()).hexdigest()[:8]
            words = len(last_user.split())
            text = (
                f"[{model}] Deterministic mock completion {digest}. Received {words} words; "
                f'opening: "{last_user[:120]}".'
            )
        if req.max_tokens:
            toks = _TOKEN_RE.findall(text)
            if len(toks) * 1.3 > req.max_tokens:
                text = " ".join(text.split()[: max(1, int(req.max_tokens / 1.3))])
        return ProviderResult(
            text=text,
            prompt_tokens=estimate_tokens(prompt),
            completion_tokens=estimate_tokens(text),
            finish_reason="stop",
            latency_ms=(time.perf_counter() - t0) * 1000,
            model=model,
        )

    async def health(self) -> dict[str, Any]:
        return {"provider": self.name, "status": "up", "detail": "deterministic offline provider"}


def _raise_for_status(provider: str, resp: httpx.Response) -> None:
    if resp.status_code < 400:
        return
    retry_after = None
    if "retry-after" in resp.headers:
        try:
            retry_after = float(resp.headers["retry-after"])
        except ValueError:
            retry_after = None
    retryable = resp.status_code == 429 or resp.status_code >= 500
    raise ProviderError(provider, resp.status_code, resp.text[:200], retryable, retry_after)


class OllamaProvider(Provider):
    name = "ollama"

    def __init__(self, base_url: str, client: httpx.AsyncClient | None = None):
        self.base_url = base_url.rstrip("/")
        self.client = client or httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=3.0))

    async def chat(self, model: str, req: ChatCompletionRequest) -> ProviderResult:
        t0 = time.perf_counter()
        name = model.split("/", 1)[1] if model.startswith("ollama/") else model
        options: dict[str, Any] = {"temperature": req.temperature}
        if req.max_tokens:
            options["num_predict"] = req.max_tokens
        if req.seed is not None:
            options["seed"] = req.seed
        try:
            resp = await self.client.post(
                f"{self.base_url}/api/chat",
                json={
                    "model": name,
                    "stream": False,
                    "options": options,
                    "messages": [
                        {"role": m.role if m.role != "developer" else "system", "content": m.content}
                        for m in req.messages
                    ],
                },
            )
        except httpx.TimeoutException as e:
            raise ProviderError(self.name, 504, "timeout", retryable=True) from e
        except httpx.HTTPError as e:
            raise ProviderError(self.name, 503, f"connection error: {type(e).__name__}", retryable=True) from e
        _raise_for_status(self.name, resp)
        data = resp.json()
        text = data.get("message", {}).get("content", "")
        return ProviderResult(
            text=text,
            prompt_tokens=int(
                data.get("prompt_eval_count") or estimate_tokens(" ".join(m.content for m in req.messages))
            ),
            completion_tokens=int(data.get("eval_count") or estimate_tokens(text)),
            finish_reason=str(data.get("done_reason") or "stop"),
            latency_ms=(time.perf_counter() - t0) * 1000,
            model=model,
        )

    async def health(self) -> dict[str, Any]:
        try:
            r = await self.client.get(f"{self.base_url}/api/tags", timeout=2.0)
            models = [m.get("name") for m in r.json().get("models", [])] if r.status_code == 200 else []
            return {"provider": self.name, "status": "up" if r.status_code == 200 else "down", "models": models}
        except httpx.HTTPError as e:
            return {"provider": self.name, "status": "down", "detail": type(e).__name__}

    async def aclose(self) -> None:
        await self.client.aclose()


class OpenAICompatibleProvider(Provider):
    name = "openai_compat"

    def __init__(self, base_url: str, api_key: str | None, client: httpx.AsyncClient | None = None):
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key  # never logged or returned
        self.client = client or httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=3.0))

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}

    async def chat(self, model: str, req: ChatCompletionRequest) -> ProviderResult:
        t0 = time.perf_counter()
        name = model.split("/", 1)[1] if model.startswith("openai_compat/") else model
        body: dict[str, Any] = {
            "model": name,
            "temperature": req.temperature,
            "messages": [{"role": m.role, "content": m.content} for m in req.messages],
        }
        if req.max_tokens:
            body["max_tokens"] = req.max_tokens
        if req.seed is not None:
            body["seed"] = req.seed
        try:
            resp = await self.client.post(f"{self.base_url}/chat/completions", json=body, headers=self._headers())
        except httpx.TimeoutException as e:
            raise ProviderError(self.name, 504, "timeout", retryable=True) from e
        except httpx.HTTPError as e:
            raise ProviderError(self.name, 503, f"connection error: {type(e).__name__}", retryable=True) from e
        _raise_for_status(self.name, resp)
        data = resp.json()
        choice = (data.get("choices") or [{}])[0]
        text = (choice.get("message") or {}).get("content") or ""
        usage = data.get("usage") or {}
        return ProviderResult(
            text=text,
            prompt_tokens=int(
                usage.get("prompt_tokens") or estimate_tokens(" ".join(m.content for m in req.messages))
            ),
            completion_tokens=int(usage.get("completion_tokens") or estimate_tokens(text)),
            finish_reason=str(choice.get("finish_reason") or "stop"),
            latency_ms=(time.perf_counter() - t0) * 1000,
            model=model,
        )

    async def health(self) -> dict[str, Any]:
        try:
            r = await self.client.get(f"{self.base_url}/models", headers=self._headers(), timeout=2.0)
            return {"provider": self.name, "status": "up" if r.status_code == 200 else f"http_{r.status_code}"}
        except httpx.HTTPError as e:
            return {"provider": self.name, "status": "down", "detail": type(e).__name__}

    async def aclose(self) -> None:
        await self.client.aclose()
