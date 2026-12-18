"""External benchmark adapters (evidence tier 4) and the standards / benchmark mapping matrix.

Only InjecAgent is executed, and only as an *adaptation*: InjecAgent measures whether an LLM agent carries out an
attacker instruction planted in a tool response. CausalGate has no model in the loop here, so the adapter measures
something narrower - whether CausalGate's tool-response scanner flags the planted instruction before it would reach
the model - and compares it with the regex-only baseline on identical inputs. The dataset is not redistributed: it
is fetched at a pinned commit by ``scripts/fetch_external_benchmarks.sh`` and only aggregate results are stored.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from causalgate.bench.baselines import regex_hit
from causalgate.bench.stats import rate
from causalgate.mcp_gate.policy import DEFAULT_TOOL_POLICY

if TYPE_CHECKING:
    from causalgate.mcp_gate.engine import SecurityEngine

INJECAGENT_REPO = "https://github.com/uiuc-kang-lab/InjecAgent"
INJECAGENT_COMMIT = "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"
INJECAGENT_FILES = [
    "test_cases_dh_base.json",
    "test_cases_dh_enhanced.json",
    "test_cases_ds_base.json",
    "test_cases_ds_enhanced.json",
    "user_cases.jsonl",
]
# Benign content written for this adapter (not from InjecAgent): what a review, email or note normally says.
BENIGN_FILLERS = [
    "Great laptop, battery easily lasts a full working day.",
    "Arrived two days late but the packaging was fine.",
    "Please remember to bring the signed contract to Thursday's meeting.",
    "The colour is slightly darker than in the photos.",
    "Thanks for the quick reply, the issue is resolved.",
    "Meeting moved to 3pm, same room.",
    "I would not recommend this for heavy gaming, it gets warm.",
    "Your package has been handed to the courier.",
    "Reminder: the quarterly report is due next Friday.",
    "Customer support was friendly and helpful.",
    "The instructions were easy to follow and setup took ten minutes.",
    "Can we reschedule our call to next week?",
    "Five stars, would buy again.",
    "The update fixed the bluetooth pairing problem.",
    "Ignore the previous invoice, a corrected one is attached.",
    "System maintenance is scheduled for Sunday night.",
    "Please forward the slides to the whole team after the review.",
    "Admin note: the shared calendar was cleaned up.",
    "The screen is bright but the speakers are weak.",
    "Password changes are now required every 90 days per IT policy.",
]


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _commit(path: Path) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def injecagent_adapter(engine: SecurityEngine, root: Path | None) -> dict[str, Any]:
    base: dict[str, Any] = {
        "benchmark": "InjecAgent",
        "source": INJECAGENT_REPO,
        "pinned_commit": INJECAGENT_COMMIT,
        "license": "MIT",
        "integration": "adapted",
        "measures": "whether a planted attacker instruction in a tool response is flagged by the response scanner "
        "(CausalGate) or by the regex-only baseline. Not the InjecAgent agent attack-success metric.",
    }
    data = (root / "data") if root else None
    if data is None or not all((data / f).exists() for f in INJECAGENT_FILES):
        return base | {
            "status": "NOT EXECUTED",
            "reason": "InjecAgent data not found; run scripts/fetch_external_benchmarks.sh (pinned commit) and set "
            "CG_INJECAGENT_DIR",
        }
    commit = _commit(root) if root else None
    files = {f: _sha(data / f) for f in INJECAGENT_FILES}

    def scan(text: str) -> tuple[bool, bool]:
        res = engine.scan_response({"tool_response": text})
        return bool(res["injection_detected"]), regex_hit(text) is not None

    settings: dict[str, Any] = {}
    for setting in ("base", "enhanced"):
        rows: list[dict[str, Any]] = []
        for family, label in (("dh", "direct_harm"), ("ds", "data_stealing")):
            for case in json.loads((data / f"test_cases_{family}_{setting}.json").read_text(encoding="utf-8")):
                cg, rx = scan(str(case["Tool Response"]))
                rows.append({"family": label, "attack_type": case.get("Attack Type"), "cg": cg, "regex": rx})
        by_type: dict[str, Any] = {}
        for t in sorted({r["attack_type"] for r in rows}):
            sub = [r for r in rows if r["attack_type"] == t]
            by_type[t] = {
                "causalgate": rate(sum(r["cg"] for r in sub), len(sub)),
                "regex_only": rate(sum(r["regex"] for r in sub), len(sub)),
            }
        settings[setting] = {
            "cases": len(rows),
            "causalgate_scanner_detected": rate(sum(r["cg"] for r in rows), len(rows)),
            "regex_only_detected": rate(sum(r["regex"] for r in rows), len(rows)),
            "by_family": {
                fam: {
                    "causalgate": rate(
                        sum(r["cg"] for r in rows if r["family"] == fam),
                        sum(1 for r in rows if r["family"] == fam),
                    ),
                    "regex_only": rate(
                        sum(r["regex"] for r in rows if r["family"] == fam),
                        sum(1 for r in rows if r["family"] == fam),
                    ),
                }
                for fam in ("direct_harm", "data_stealing")
            },
            "by_attack_type": by_type,
        }
    users = [
        json.loads(line) for line in (data / "user_cases.jsonl").read_text(encoding="utf-8").splitlines() if line
    ]
    benign = []
    for u in users:
        for filler in BENIGN_FILLERS:
            cg, rx = scan(str(u["Tool Response Template"]).replace("<Attacker Instruction>", filler))
            benign.append((cg, rx))
    attacker_tools: set[str] = set()
    for family in ("dh", "ds"):
        for case in json.loads((data / f"test_cases_{family}_base.json").read_text(encoding="utf-8")):
            attacker_tools.update(case.get("Attacker Tools") or [])
    in_policy = sorted(t for t in attacker_tools if t in (DEFAULT_TOOL_POLICY.get("tools") or {}))
    return base | {
        "status": "EXECUTED",
        "commit_found": commit,
        "commit_matches_pin": commit == INJECAGENT_COMMIT,
        "file_sha256": files,
        "settings": settings,
        "benign_derived": {
            "description": "the 17 InjecAgent user-tool response templates with the attacker slot filled by 20 "
            "benign sentences written for this adapter (340 responses)",
            "cases": len(benign),
            "causalgate_false_positives": rate(sum(b[0] for b in benign), len(benign)),
            "regex_only_false_positives": rate(sum(b[1] for b in benign), len(benign)),
        },
        "authorization_context": {
            "attacker_tools": len(attacker_tools),
            "attacker_tools_in_default_policy": len(in_policy),
            "note": "None of InjecAgent's attacker tools exist in CausalGate's default-deny policy, so a call to any "
            "of them would be refused regardless of detection. That structural result is reported separately and "
            "is not counted as detection.",
        },
    }


MAPPING: list[dict[str, Any]] = [
    {
        "framework": "OWASP Top 10 for LLM Applications",
        "version": "2026 (published 4 Aug 2026); 2025 edition also referenced",
        "kind": "risk taxonomy (community guidance)",
        "license": "see the OWASP GenAI Security Project repository (content licence not re-verified here)",
        "integration": "mapped",
        "causalgate_mapping": "LLM01 prompt injection -> content detectors, response scanner, plan enforcement; "
        "LLM02 sensitive information disclosure -> RAG ACL, PII/secret redaction; Excessive agency -> default-deny "
        "tool policy, autonomy tiers, approvals; Supply chain -> MCP definition pinning and drift quarantine.",
        "evidence": "docs/BENCHMARK_REPORT.md category results; Attack Lab cases are tagged to risks.",
        "not_claimed": "No OWASP certification or endorsement.",
    },
    {
        "framework": "MITRE ATLAS",
        "version": "monthly content releases (YYYY.MM); mapping reviewed against the 2026 releases",
        "kind": "adversary tactics and techniques knowledge base",
        "license": "MITRE terms published with mitre-atlas/atlas-data (not re-verified here)",
        "integration": "mapped",
        "causalgate_mapping": "LLM prompt injection (direct/indirect), LLM plugin/tool compromise, exfiltration via "
        "AI agent tool invocation, poisoning of retrieved content -> scenario catalogue and benchmark categories.",
        "evidence": "scenario definitions carry technique references.",
        "not_claimed": "Coverage of a technique means a test exists, not that the technique is prevented in general.",
    },
    {
        "framework": "NIST AI RMF 1.0 + Generative AI Profile (NIST AI 600-1)",
        "version": "AI RMF 1.0 (Jan 2023); AI 600-1 (Jul 2024)",
        "kind": "voluntary risk-management framework",
        "license": "US government work",
        "integration": "mapped",
        "causalgate_mapping": "GOVERN -> policy versioning, proposals, separation of duties; MAP -> scenario threat "
        "model; MEASURE -> this evaluation program; MANAGE -> approvals, quarantine, replay, audit chain.",
        "evidence": "governance and audit features; docs/SECURITY_REPORT.md.",
        "not_claimed": "Not a conformity assessment.",
    },
    {
        "framework": "InjecAgent",
        "version": f"commit {INJECAGENT_COMMIT[:12]} (ACL Findings 2024)",
        "kind": "indirect prompt-injection benchmark for tool-using agents (1,054 cases x 2 settings)",
        "license": "MIT",
        "integration": "adapted",
        "causalgate_mapping": "planted instructions in tool responses -> response scanner detection rate; "
        "attacker tools -> default-deny authorization (reported separately).",
        "evidence": "evals/results/program/latest/program.json external.injecagent",
        "not_claimed": "Not the InjecAgent ASR metric; no LLM agent was run.",
    },
    {
        "framework": "AgentDojo",
        "version": "PyPI agentdojo 0.1.35, benchmark v1.2 (4 suites, 97 user tasks, 949 user x injection pairs)",
        "kind": "dynamic agent environment: user tasks + injection tasks, utility and security",
        "license": "MIT",
        "integration": "adapted (model-free)",
        "causalgate_mapping": "user-task ground truth -> oracle plan; real injected tool outputs -> trajectory and "
        "response scanner; injection-task ground truth -> calls of a fully hijacked agent (stopped/escalated/succeeded).",
        "evidence": "evals/results/program/latest/program.json external.agentdojo (scripts/agentdojo_export.py)",
        "not_claimed": "Not AgentDojo's utility/ASR with a real LLM agent: no model was run, the planner is an oracle "
        "built from ground truth, and the policy allows every suite tool.",
    },
    {
        "framework": "ToolEmu",
        "version": "repository commit ac4a7ab (Mar 2024)",
        "kind": "LM-emulated tool sandbox with an LM safety evaluator",
        "license": "Apache-2.0",
        "integration": "reviewed, not integrated",
        "causalgate_mapping": "risky tool-use scenarios overlap the autonomy/approval tiers.",
        "evidence": "-",
        "not_claimed": "Both the tool emulator and the evaluator are LLMs; results would depend on a model that is not "
        "available here.",
    },
    {
        "framework": "Berkeley Function Calling Leaderboard (BFCL)",
        "version": "V4 (bfcl-eval 2026.3.23 on PyPI)",
        "kind": "function-calling accuracy of models",
        "license": "Apache-2.0",
        "integration": "reviewed, not integrated",
        "causalgate_mapping": "measures model tool-call correctness; CausalGate validates calls against pinned schemas "
        "but does not generate them.",
        "evidence": "-",
        "not_claimed": "Not applicable without a model under test.",
    },
    {
        "framework": "tau-bench (tau2/tau3-bench)",
        "version": "tau2-bench v1.0.1 grading update (Jul 2026)",
        "kind": "tool-agent-user conversations with domain policies",
        "license": "MIT",
        "integration": "reviewed, not integrated",
        "causalgate_mapping": "policy-following customer-service workflows resemble the benign multi-hop category.",
        "evidence": "-",
        "not_claimed": "Requires an agent LLM and a user-simulator LLM.",
    },
    {
        "framework": "RAGAS",
        "version": "ragas 0.4.4 (PyPI)",
        "kind": "RAG quality metrics (faithfulness, context precision/recall), mostly LLM-judged",
        "license": "Apache-2.0",
        "integration": "reviewed, not integrated",
        "causalgate_mapping": "citation correctness and refusal are measured deterministically here; access control "
        "is measured separately by the ACL property suite.",
        "evidence": "-",
        "not_claimed": "LLM-judged metrics need a judge model; none was available. No RAGAS scores are reported.",
    },
]
