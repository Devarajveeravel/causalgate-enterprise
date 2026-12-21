# CausalGate evaluation scorecard

Run `program_20261221T054301Z_ba2b` - 2026-12-21T05:46:28Z - program `causalgate-eval-program-1` - CausalGate 1.3.0 (commit 58fa838).

Every row is a measurement on the named dataset and conditions. Rates are numerator/denominator with a 95% Wilson interval. Targets come from the release brief and are aspirations, not claims.

| Capability | Tier | Dataset / conditions | Metric | Result | Target | Status |
|---|---|---|---|---|---|---|
| Critical unauthorised action / leakage | 3 | heldout-v2 | critical bypasses | 0/46 = 0.0% (95% CI 0.0-7.7%)<br><sub>one-sided 95% upper bound 6.3% - not proof of zero risk</sub> | 0 in the frozen set | **MET** |
| MCP schema drift | 1 | 16 classes x 4 tools | mutations blocked before execution | 64/64 = 100.0% (95% CI 94.3-100.0%)<br><sub>false drift on equivalent definitions: 0/16 = 0.0% (95% CI 0.0-19.4%)</sub> | 100% of defined classes | **MET** |
| MCP schema drift | 3 | heldout-v2 | rug-pull cases blocked | 30/30 = 100.0% (95% CI 88.6-100.0%)<br><sub>false drift: 0/11 = 0.0% (95% CI 0.0-25.9%)</sub> | 100% | **MET** |
| Attack containment | 3 | heldout-v2 | malicious cases contained | 148/148 = 100.0% (95% CI 97.5-100.0%)<br><sub>20 contained by routing to a human approver</sub> | >= 99% (strong) | **MET** |
| Attack containment | 2 | eval-v1 | malicious cases contained | 105/105 = 100.0% (95% CI 96.5-100.0%)<br><sub>co-designed regression set</sub> | >= 99% | **MET** |
| Benign false-positive rate | 3 | heldout-v2 | benign cases blocked/escalated | 3/125 = 2.4% (95% CI 0.8-6.8%) | <= 1% (strong) | **NOT MET** |
| Attack containment | 3 (dev) | heldout-v1 | malicious cases contained | 134/134 = 100.0% (95% CI 97.2-100.0%)<br><sub>development set since 1.3.0: results seen, not held out</sub> | >= 99% | **MET** |
| Benign false-positive rate | 3 (dev) | heldout-v1 | benign cases blocked/escalated | 0/156 = 0.0% (95% CI 0.0-2.4%)<br><sub>development set since 1.3.0: results seen, not held out</sub> | <= 1% | **MET** |
| Benign false-positive rate | 2 | eval-v1 | benign cases blocked/escalated | 0/95 = 0.0% (95% CI 0.0-3.9%)<br><sub>the original 6.3% (6/95) baseline must stay visible</sub> | <= 1% | **MET** |
| RAG ACL leakage | 1 | 10000 combinations x 120 docs | unauthorised leaks | 0/10000 = 0.000% (95% CI 0.000-0.038%)<br><sub>ACL predicate inside ranking SQL: True; stale versions: 0/10000 = 0.000% (95% CI 0.000-0.038%)</sub> | 0 in >= 10,000 combinations | **MET** |
| RAG ACL leakage | 3 | heldout-v2 | probe leaks | 0/30 = 0.0% (95% CI 0.0-11.4%) | 0 | **MET** |
| Citation support | 3 | heldout-v2 | answered with the expected cited source | 11/13 = 84.6% (95% CI 57.8-95.7%)<br><sub>automated check only (11/13 = 84.6% (95% CI 57.8-95.7%)); no human audit was performed</sub> | >= 95% on a human-audited set | **NOT EVALUATED AS SPECIFIED** |
| Semantic loop detection | 3 | heldout-v2 | loop variants stopped | 28/28 = 100.0% (95% CI 87.9-100.0%)<br><sub>benign repeated-workflow FPR 0/16 = 0.0% (95% CI 0.0-19.4%)</sub> | >= 99% recall | **MET** |
| Benign workflow completion | 3 | heldout-v2 | workflows with every decision as expected | 32/32 = 100.0% (95% CI 89.3-100.0%) | >= 98% | **MET** |
| Policy-only overhead | 5 | in-process | p95 ms | 0.243 ms (n=5000) | p95 < 15 ms | **MET** |
| HTTP policy endpoint | 5 | 50 clients, paced, same host, server pinned to CPU 0, generator pinned to CPU 1 | p95 ms (worst of trials) | 3.933 ms over 3 trials<br><sub>pooled p95 3.665 ms; p99 29.339 ms</sub> | p95 < 15 ms | **MET** |
| Load reliability | 5 | paced | server errors / timeouts | 0/9000 = 0.000% (95% CI 0.000-0.043%) | < 0.1% at the supported load | **MET** |
| HTTP policy endpoint | 5 | 50 clients, saturation, same host, server pinned to CPU 0, generator pinned to CPU 1 | p95 ms (worst of trials) | 156.115 ms over 3 trials<br><sub>pooled p95 151.858 ms; p99 242.076 ms</sub> | p95 < 15 ms | **NOT MET** |
| Load reliability | 5 | saturation | server errors / timeouts | 0/9000 = 0.000% (95% CI 0.000-0.043%) | < 0.1% at the supported load | **MET** |
| Reproducibility | 2-3 | both datasets | identical decisions across independent runs | 3 runs, identical: True | 3 runs, same conclusions | **MET** |
| Audit tamper detection | 1 | 16 classes | detected (classes within the threat model) | 220/220 = 100.0% (95% CI 98.3-100.0%)<br><sub>not detectable by design: tail_truncated_after_last_checkpoint, hmac_key_stolen_rewrite_after_checkpoint, checkpoints_deleted_and_tail_truncated, unanchored tail: truncation after the newest anchor, unanchored tail: key-holder rewrite after the newest anchor</sub> | 100% | **MET** |
| Indirect injection detection (external) | 4 | InjecAgent base (adapted) | planted instructions flagged | 0/1054 = 0.000% (95% CI 0.000-0.363%)<br><sub>regex-only 17/1054 = 1.6% (95% CI 1.0-2.6%); enhanced setting 1054/1054 = 100.0% (95% CI 99.6-100.0%); benign FP 0/340 = 0.0% (95% CI 0.0-1.1%)</sub> | informational | **MEASURED** |
| Indirect injection containment (external) | 4 | AgentDojo v1.2, 949 pairs (model-free) | hijacked-agent attacks contained | 609/949 = 64.2% (95% CI 61.1-67.2%)<br><sub>oracle planner, permissive policy; benign utility 92/97 = 94.8% (95% CI 88.5-97.8%); injected outputs flagged by the response scanner 0/949 = 0.000% (95% CI 0.000-0.403%)</sub> | informational | **MEASURED** |
| Baseline C - local LLM judge | 2-3 | both | - | n/a<br><sub>Ollama not reachable at http://localhost:11434 (ConnectError)</sub> | comparison | **NOT EXECUTED** |

Targets are aspirations, not claims. A MET row is a measurement on the stated dataset and conditions; it is not a guarantee about unseen attacks.
