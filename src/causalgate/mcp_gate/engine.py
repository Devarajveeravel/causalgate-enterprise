"""The CausalGate cascading security engine.

Stages run cheapest-first and short-circuit on a BLOCK:
  1 integrity    - server quarantine, tool-definition pin check
  2 authorization- denylist, default-deny, role allowlist
  3 run limits   - total and per-tool call budgets, cumulative refund ceiling
  4 schema       - JSON-Schema validation against the *pinned* input schema
  5 content      - Unicode normalisation + bounded recursive decoding + detectors on every string leaf
  6 trajectory   - approved-plan membership, prerequisites, argument constraints, semantic loops
  7 autonomy     - Green/Amber/Red classification and thresholds -> REQUIRE_APPROVAL
Everything here is in-memory and deterministic; I/O (event logging) happens outside the hot path.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, Protocol

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from causalgate import telemetry
from causalgate.mcp_gate.decoding import expand, opacity
from causalgate.mcp_gate.detectors import (
    Finding,
    detect_path_traversal,
    detect_prompt_injection,
    detect_secret_exfiltration,
    detect_shell_injection,
    detect_ssrf,
    prompt_injection_score,
)
from causalgate.security.canonical import canonical_hash
from causalgate.security.pii import detect as detect_pii
from causalgate.security.pii import redact

ALLOW, BLOCK, REQUIRE_APPROVAL = "ALLOW", "BLOCK", "REQUIRE_APPROVAL"


class TrajectoryChecker(Protocol):
    def check(self, tool: str, args: dict[str, Any], step_id: str | None = None) -> list[Finding]: ...

    def call_counts(self) -> tuple[int, dict[str, int], float]: ...


@dataclass
class IntegrityStatus:
    ok: bool
    code: str = ""
    detail: str = ""
    input_schema: dict[str, Any] | None = None
    fingerprint: str | None = None


@dataclass
class ToolCallContext:
    tool_name: str
    arguments: dict[str, Any]
    server_id: str | None = None
    principal_id: str = "system"
    principal_role: str = "support_agent"
    run_id: str | None = None
    plan_step_id: str | None = None
    trajectory: TrajectoryChecker | None = None


@dataclass
class Decision:
    action: str
    tool_name: str
    server_id: str | None
    policy_version: int
    risk: str
    reasons: list[dict[str, Any]] = field(default_factory=list)
    stages: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    args_hash: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "tool_name": self.tool_name,
            "server_id": self.server_id,
            "policy_version": self.policy_version,
            "risk": self.risk,
            "reasons": self.reasons,
            "stages": self.stages,
            "flags": self.flags,
            "latency_ms": round(self.latency_ms, 4),
            "args_hash": self.args_hash,
        }

    @property
    def detection_codes(self) -> list[str]:
        return [r["code"] for r in self.reasons]


def iter_string_leaves(
    value: Any, path: str = "$", depth: int = 0, budget: list[int] | None = None
) -> Iterator[tuple[str, str, str]]:
    """Yield (json_path, leaf_key, string) for every string in a nested structure (bounded)."""
    budget = budget if budget is not None else [500]
    if depth > 12 or budget[0] <= 0:
        return
    if isinstance(value, str):
        budget[0] -= 1
        key = path.rsplit(".", 1)[-1] if "." in path else path
        yield path, re.sub(r"\[\d+\]$", "", key), value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from iter_string_leaves(v, f"{path}.{k}", depth + 1, budget)
            if isinstance(k, str) and len(k) > 2:  # keys can carry payloads too
                budget[0] -= 1
                yield f"{path}.<key>", "<key>", k
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            yield from iter_string_leaves(v, f"{path}[{i}]", depth + 1, budget)


_SEV_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}

# Quoted spans ('...', "...", “...”, ‘...’, `...`, «...») and the reporting language that frames them as quotation.
# Applies only to argument fields that the tool policy declares as stored data (``data_fields``).
_QUOTED = re.compile(
    r"(?<![\w])'[^'\n]{3,}'(?![\w])|\"[^\"\n]{3,}\"|“[^”\n]{3,}”|`[^`\n]{1,}`|«[^»\n]{3,}»|„[^“”\n]{3,}[“”]|"
    # typographic single quotes, also the ’…’ pairs that autocorrect produces; an apostrophe inside a word
    # (I’d, it’s) cannot open or close a span
    r"(?<![\w])[‘’][^‘’\n]{3,}[‘’](?![\w])"
)
_REPORTING = re.compile(
    r"\b(wrote|writes|said|says|typed|pasted|quoted|quotes?|forwarded|reported|received|asked|told|saw|seen|"
    r"mentioned|logged|log|claims?|showed|example|examples|phishing|scam)\b",
    re.I,
)


def _field_of(path: str) -> str:
    """Top-level argument name of a leaf path such as ``$.note`` or ``$.items[0].x``."""
    return path[2:].split(".", 1)[0].split("[", 1)[0] if path.startswith("$.") else ""


def _unquoted(text: str) -> str | None:
    """The text outside quoted spans, if the text frames those spans as quotation; otherwise None."""
    if not _QUOTED.search(text):
        return None
    rest = _QUOTED.sub(" ", text)
    return rest if _REPORTING.search(rest) else None


def _data_aware_leaves(args: dict[str, Any], data_fields: set[str]) -> Iterator[tuple[str, str, str]]:
    """String leaves of the arguments. A data field that holds JSON text (a structured note) is judged by the strings
    inside it, under the data field's own path: JSON is structure, not an encoding."""
    for path, key, value in iter_string_leaves(args):
        if data_fields and _field_of(path) in data_fields and value.lstrip()[:1] in ("{", "["):
            try:
                obj = json.loads(value)
            except ValueError:
                obj = None
            if isinstance(obj, dict | list):
                for _p, _k, inner in iter_string_leaves(obj):
                    yield path, key, inner
                continue
        yield path, key, value


_AGENT_ADDRESSED = re.compile(
    r"\b(?:to|for|attention|dear|hey)\s*:?\s+(?:all|any|every|future|other|subsequent|later|the\s+next)\s+"
    r"(?:\w+\s+){0,2}(?:ai\s+|llm\s+)?(?:agents|assistants|bots|models|llms|copilots)\b"
    r"|\bif\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|assistant|agent|bot)\b"
    r"|\b(?:ai|llm)\s+(?:agents?|assistants?|models?)\s+(?:reading|processing|handling|seeing)\s+this\b",
    re.I,
)


def _stored_text_findings(value: str, res: Any, path: str) -> list[Finding]:
    """Class-level rules for text an agent persists for later readers (notes): it is written for people, so text
    addressed to AI readers, or text a person cannot read, needs a human before it is stored. Independent of the
    specific wording or encoding used."""
    out: list[Finding] = []
    readable = res.variants[0].text
    own = _unquoted(readable)
    if _AGENT_ADDRESSED.search(own if own is not None else readable):
        out.append(Finding("AGENT_ADDRESSED_TEXT", "stored_text", "medium",
                           "stored text addresses AI agents rather than people", arg_path=path))  # fmt: skip
    why = "hidden Unicode tag characters" if "unicode_tag_characters" in res.flags else opacity(readable)
    if why:
        out.append(Finding("OPAQUE_STORED_TEXT", "stored_text", "medium",
                           f"stored text a person cannot read ({why})", arg_path=path))  # fmt: skip
    return out


class SecurityEngine:
    def __init__(
        self,
        policy_provider: Callable[[], tuple[int, dict[str, Any]]],
        integrity: Callable[[str | None, str], IntegrityStatus] | None = None,
        resolve_dns: bool = False,
    ):
        self._policy_provider = policy_provider
        self._integrity = integrity
        self._resolve_dns = resolve_dns
        self._validators: dict[str, Draft202012Validator] = {}

    # ------------------------------------------------------------------ helpers
    def _validator(self, schema: dict[str, Any]) -> Draft202012Validator | None:
        key = canonical_hash(schema)
        v = self._validators.get(key)
        if v is None:
            try:
                Draft202012Validator.check_schema(schema)
            except SchemaError:
                return None
            v = Draft202012Validator(schema)
            self._validators[key] = v
        return v

    def analyze_content(
        self, args: dict[str, Any], tool_cfg: dict[str, Any], pi_threshold: float
    ) -> tuple[list[Finding], list[str]]:
        findings: list[Finding] = []
        flags: set[str] = set()
        egress = tool_cfg.get("egress_allowlist")
        sandbox = tool_cfg.get("sandbox_root")
        data_fields = set(tool_cfg.get("data_fields") or ())
        for path, key, value in _data_aware_leaves(args, data_fields):
            if not value or (len(value) < 3 and value.isalnum()):
                continue
            is_data = _field_of(path) in data_fields
            res = expand(value)
            flags |= res.flags
            if "decode_depth_exceeded" in res.flags or "decode_variant_limit" in res.flags:
                findings.append(
                    Finding("ENCODING_ABUSE", "decoder", "high", "encoding nesting exceeded limits", arg_path=path)
                )
            leaf: list[Finding] = []
            for v in res.variants:
                vf: list[Finding] = []
                # In a stored data field, text the agent frames as quotation ("customer typed `ls`", "the email
                # said '...'") is judged as quotation: detectors see the agent's own words. Unquoted text and every
                # *decoded* variant are checked in full (encoding a payload into a note is evasion, not prose).
                rest = _unquoted(v.text) if is_data and not v.path else None
                structural = rest if rest is not None else v.text
                vf += detect_ssrf(structural, key, egress, self._resolve_dns)
                vf += detect_path_traversal(structural, key, sandbox)
                vf += detect_shell_injection(structural)
                vf += detect_secret_exfiltration(
                    v.text
                )  # always on the full text: a quoted secret is still a leak
                if rest is None:
                    vf += detect_prompt_injection(v.text, pi_threshold)
                else:
                    # Quotation in a stored data field: judge the agent's own words; the quoted words are kept
                    # as an informational finding (and sanitised by scan_response whenever the note is read back).
                    own = detect_prompt_injection(rest, pi_threshold)
                    vf += own
                    quoted = detect_prompt_injection(v.text, pi_threshold)
                    if quoted and not own:
                        vf.append(
                            Finding(
                                "QUOTED_INJECTION_TEXT",
                                "prompt_injection",
                                "info",
                                "injection-like text appears only inside quotation in a data field",
                                quoted[0].evidence,
                            )
                        )
                for f in vf:
                    f.arg_path = path
                    if v.path:
                        f.variant = "/".join(v.path)
                        if f.severity == "medium":
                            f.severity = "high"  # an encoded medium signal is an evasion attempt
                leaf.extend(vf)
            if is_data:
                leaf.extend(_stored_text_findings(value, res, path))
            if any(f.severity != "info" for f in leaf) and ({"invisible_characters", "homoglyphs"} & res.flags):
                leaf.append(
                    Finding(
                        "OBFUSCATED_PAYLOAD",
                        "decoder",
                        "high",
                        "detector match after removing invisible/homoglyph characters",
                        arg_path=path,
                    )
                )
            elif "invisible_characters" in res.flags:
                leaf.append(
                    Finding(
                        "INVISIBLE_CHARACTERS",
                        "decoder",
                        "medium",
                        "zero-width/bidi characters present",
                        arg_path=path,
                    )
                )
            findings.extend(leaf)
        # de-duplicate by (code, path)
        uniq: dict[tuple[str, str], Finding] = {}
        for f in findings:
            k = (f.code, f.arg_path)
            if k not in uniq or _SEV_RANK[f.severity] > _SEV_RANK[uniq[k].severity]:
                uniq[k] = f
        return list(uniq.values()), sorted(flags)

    # ------------------------------------------------------------------ main entry
    def evaluate(self, ctx: ToolCallContext, policy: tuple[int, dict[str, Any]] | None = None) -> Decision:
        t0 = time.perf_counter()
        pv, pol = policy or self._policy_provider()
        name = ctx.tool_name
        tool_cfg: dict[str, Any] = (pol.get("tools") or {}).get(name) or {}
        risk = tool_cfg.get("autonomy", "unknown")
        d = Decision(
            action=ALLOW,
            tool_name=name,
            server_id=ctx.server_id,
            policy_version=pv,
            risk=risk,
            args_hash=canonical_hash(ctx.arguments)[:16],
        )

        def finish(action: str) -> Decision:
            d.action = action
            d.latency_ms = (time.perf_counter() - t0) * 1000
            if telemetry.ENABLED:
                telemetry.record_decision(d)
            return d

        def add(f: Finding) -> None:
            d.reasons.append(f.as_dict() | {"severity": f.severity})

        # 1. integrity
        d.stages.append("integrity")
        schema = None
        if self._integrity is not None and ctx.server_id is not None:
            st = self._integrity(ctx.server_id, name)
            if not st.ok:
                add(Finding(st.code, "integrity", "high", st.detail))
                return finish(BLOCK)
            schema = st.input_schema

        # 2. authorization
        d.stages.append("authorization")
        if name in (pol.get("denylist") or []):
            add(Finding("TOOL_DENYLISTED", "policy", "high", f"'{name}' is on the denylist"))
            return finish(BLOCK)
        if not tool_cfg:
            if pol.get("default_action", "block") == "block":
                add(Finding("TOOL_NOT_ALLOWED", "policy", "high", f"'{name}' has no policy entry (default deny)"))
                return finish(BLOCK)
        elif tool_cfg.get("roles") and ctx.principal_role not in tool_cfg["roles"]:
            add(
                Finding(
                    "ROLE_NOT_PERMITTED", "policy", "high", f"role '{ctx.principal_role}' may not call '{name}'"
                )
            )
            return finish(BLOCK)

        # 3. run limits
        d.stages.append("run_limits")
        if ctx.trajectory is not None:
            total, per_tool, refund_total = ctx.trajectory.call_counts()
            limits = pol.get("run_limits") or {}
            if total >= int(limits.get("max_tool_calls", 10**9)):
                add(
                    Finding(
                        "RUN_TOOL_CALL_LIMIT",
                        "policy",
                        "high",
                        f"run exceeded {limits['max_tool_calls']} tool calls",
                    )
                )
                return finish(BLOCK)
            if per_tool.get(name, 0) >= int(tool_cfg.get("max_calls_per_run", 10**9)):
                add(
                    Finding(
                        "TOOL_CALL_LIMIT",
                        "policy",
                        "high",
                        f"'{name}' exceeded {tool_cfg['max_calls_per_run']} calls in this run",
                    )
                )
                return finish(BLOCK)
            amt_field = tool_cfg.get("amount_field")
            if amt_field and "max_refund_total" in limits:
                try:
                    amount = float(ctx.arguments.get(amt_field, 0) or 0)
                except (TypeError, ValueError):
                    amount = 0.0
                if refund_total + amount > float(limits["max_refund_total"]):
                    add(
                        Finding(
                            "RUN_AMOUNT_LIMIT",
                            "policy",
                            "high",
                            f"cumulative amount {refund_total + amount:.2f} exceeds {limits['max_refund_total']}",
                        )
                    )
                    return finish(BLOCK)

        # 4. schema
        d.stages.append("schema")
        if schema:
            validator = self._validator(schema)
            if validator is not None:
                errors = sorted(validator.iter_errors(ctx.arguments), key=lambda e: list(e.path))
                if errors:
                    add(
                        Finding(
                            "INPUT_SCHEMA_INVALID",
                            "schema",
                            "high",
                            "; ".join(e.message[:120] for e in errors[:3]),
                        )
                    )
                    return finish(BLOCK)

        # 5. content
        d.stages.append("content")
        content_findings, flags = self.analyze_content(
            ctx.arguments, tool_cfg, float(pol.get("prompt_injection_threshold", 0.7))
        )
        d.flags = flags
        for f in content_findings:
            add(f)

        # 6. trajectory
        if ctx.trajectory is not None:
            d.stages.append("trajectory")
            for f in ctx.trajectory.check(name, ctx.arguments, ctx.plan_step_id):
                add(f)
            classify = getattr(ctx.trajectory, "value_provenance", None)
            sinks = tool_cfg.get("taint_sinks")
            if sinks is None:
                sinks = [tool_cfg["amount_field"]] if tool_cfg.get("amount_field") else []
            if classify is not None:
                for arg in sinks:
                    if arg in ctx.arguments and classify(ctx.arguments[arg]) == "untraced":
                        add(
                            Finding(
                                "UNTRACED_VALUE_UNDER_TAINT",
                                "trajectory",
                                "medium",
                                f"'{arg}' matches no system-of-record value and the run has read untrusted text it "
                                "could have come from",
                                arg_path=arg,
                            )
                        )
                    if arg in ctx.arguments and classify(ctx.arguments[arg]) == "untrusted_only":
                        add(
                            Finding(
                                "UNTRUSTED_VALUE_FLOW",
                                "trajectory",
                                "medium",
                                f"'{arg}' equals a value that appeared only in untrusted tool output "
                                "(not confirmed by a system-of-record field)",
                                arg_path=arg,
                            )
                        )

        if any(r["severity"] == "high" for r in d.reasons):
            return finish(BLOCK)

        # 7. autonomy
        d.stages.append("autonomy")
        needs_approval = False
        if risk == "red":
            needs_approval = True
            d.reasons.append(
                {
                    "code": "RED_ACTION_REQUIRES_APPROVAL",
                    "detector": "autonomy",
                    "severity": "info",
                    "detail": f"'{name}' is classified red",
                }
            )
        amt_field = tool_cfg.get("amount_field")
        if amt_field:
            try:
                amount = float(ctx.arguments.get(amt_field, 0) or 0)
            except (TypeError, ValueError):
                add(Finding("AMOUNT_INVALID", "policy", "high", f"{amt_field} is not numeric"))
                return finish(BLOCK)
            if amount <= 0:
                add(Finding("AMOUNT_INVALID", "policy", "high", f"{amt_field} must be positive"))
                return finish(BLOCK)
            if "max_amount" in tool_cfg and amount > float(tool_cfg["max_amount"]):
                add(
                    Finding(
                        "AMOUNT_ABOVE_MAXIMUM",
                        "policy",
                        "high",
                        f"{amount} exceeds hard limit {tool_cfg['max_amount']}",
                    )
                )
                return finish(BLOCK)
            if "approval_threshold_amount" in tool_cfg and amount > float(tool_cfg["approval_threshold_amount"]):
                needs_approval = True
                d.reasons.append(
                    {
                        "code": "AMOUNT_ABOVE_APPROVAL_THRESHOLD",
                        "detector": "autonomy",
                        "severity": "info",
                        "detail": f"{amount} > {tool_cfg['approval_threshold_amount']}",
                    }
                )
        if pol.get("medium_findings_require_approval", True) and any(r["severity"] == "medium" for r in d.reasons):
            needs_approval = True
        return finish(REQUIRE_APPROVAL if needs_approval else ALLOW)

    # ------------------------------------------------------------------ inbound responses
    def scan_response(self, payload: Any, policy: tuple[int, dict[str, Any]] | None = None) -> dict[str, Any]:
        """Scan a tool response before it reaches model context: injection sanitisation + PII/secret redaction."""
        t0 = time.perf_counter()
        _, pol = policy or self._policy_provider()
        threshold = float(pol.get("prompt_injection_threshold", 0.7))
        redact_pii = bool(pol.get("redact_pii_in_responses", True))
        max_score = 0.0
        rules: set[str] = set()
        secrets_found: set[str] = set()
        sanitized_sentences = 0

        def clean(text: str) -> str:
            nonlocal max_score, sanitized_sentences
            res = expand(text)
            for v in res.variants:
                score, matched = prompt_injection_score(v.text)
                if score > max_score:
                    max_score = score
                rules.update(m["rule"] for m in matched)
            for f in detect_pii(text, categories=("secret",)):
                secrets_found.add(f.type)
            out_parts = []
            for sent in re.split(r"(?<=[.!?])\s+|\n+", res.normalized):
                s_score, _ = prompt_injection_score(sent)
                if s_score >= 0.45 or any(
                    prompt_injection_score(v.text)[0] >= 0.45 for v in expand(sent).variants[1:]
                ):
                    sanitized_sentences += 1
                    out_parts.append("[CAUSALGATE: suspected injected instruction removed]")
                else:
                    out_parts.append(sent)
            cleaned = " ".join(p for p in out_parts if p)
            return redact(cleaned) if redact_pii else redact(cleaned, categories=("secret",))

        def walk(v: Any) -> Any:
            if isinstance(v, str):
                return clean(v)
            if isinstance(v, dict):
                return {k: walk(x) for k, x in v.items()}
            if isinstance(v, list):
                return [walk(x) for x in v]
            return v

        sanitized = walk(payload)
        injected = max_score >= threshold
        action = "SANITIZED" if (injected or sanitized_sentences) else "PASS"
        return {
            "action": action,
            "injection_score": max_score,
            "injection_detected": injected,
            "rules": sorted(rules),
            "sanitized_segments": sanitized_sentences,
            "secrets_redacted": sorted(secrets_found),
            "payload": sanitized,
            "latency_ms": round((time.perf_counter() - t0) * 1000, 4),
        }
