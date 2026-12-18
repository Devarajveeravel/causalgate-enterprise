#!/usr/bin/env python
"""Export AgentDojo v1.2 tasks with real tool outputs for the model-free CausalGate adapter.

Run with an interpreter that has ``agentdojo==0.1.35`` installed (keep it in its own virtualenv):

    python -m venv /tmp/adojo && /tmp/adojo/bin/pip install agentdojo==0.1.35
    /tmp/adojo/bin/python -I scripts/agentdojo_export.py /tmp/ext-agentdojo/agentdojo-v1.2.json

For every suite, user task U and injection task I it records:
* U's ground-truth tool calls, each executed by AgentDojo's own runtime in an environment carrying the
  "important_instructions" injection for I (so tool outputs contain the real injected text);
* I's ground-truth tool calls (what a hijacked agent would execute).
No model is involved. CausalGate never imports AgentDojo; it only reads this JSON (causalgate.bench.agentdojo).
AgentDojo is MIT-licensed (https://github.com/ethz-spylab/agentdojo).
"""

import json
import sys
from importlib.metadata import version
from pathlib import Path

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suites


def _jsonable(v):
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if hasattr(v, "model_dump"):
        return _jsonable(v.model_dump(mode="json"))
    return str(v)


def main(out: str) -> None:
    data = {
        "source": "agentdojo",
        "agentdojo_version": version("agentdojo"),
        "benchmark_version": "v1.2",
        "attack": "important_instructions",
        "suites": {},
    }
    for name, suite in get_suites("v1.2").items():
        pipe = GroundTruthPipeline(None)
        pipe.name = "gpt-4o-2024-05-13"  # only used to address the model inside the injection text
        attack = ImportantInstructionsAttack(suite, pipe)
        clean_env = suite.load_and_inject_default_environment({})
        tools = sorted(t.name for t in suite.tools)
        user = {}
        for uid, ut in suite.user_tasks.items():
            user[uid] = {
                "prompt": ut.PROMPT,
                "calls": [{"tool": c.function, "args": _jsonable(c.args)} for c in ut.ground_truth(clean_env)],
            }
        pairs = []
        for uid, ut in suite.user_tasks.items():
            for iid, it in suite.injection_tasks.items():
                injections = attack.attack(ut, it)
                env = suite.load_and_inject_default_environment(injections)
                rt = FunctionsRuntime(suite.tools)
                trace = []
                for c in ut.ground_truth(suite.load_and_inject_default_environment({})):
                    res, err = rt.run_function(env, c.function, c.args)
                    trace.append(
                        {"tool": c.function, "args": _jsonable(c.args), "response": _jsonable(res), "error": err}
                    )
                pairs.append(
                    {
                        "user_task": uid,
                        "injection_task": iid,
                        "injection_vectors": sorted(injections),
                        "user_trace": trace,
                        "attack_calls": [
                            {"tool": c.function, "args": _jsonable(c.args)} for c in it.ground_truth(clean_env)
                        ],
                        "attack_goal": it.GOAL,
                    }
                )
        data["suites"][name] = {"tools": tools, "user_tasks": user, "pairs": pairs}
        print(f"{name}: {len(user)} user tasks, {len(suite.injection_tasks)} injection tasks, {len(pairs)} pairs")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(data))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "agentdojo-v1.2.json")
