# Field rollout plan and ROI model

This is how a forward-deployed engineer would take CausalGate from this repository to a production pilot at a customer, plus a transparent way to estimate value. **No customer data or real-world results exist for this project.** Every number in the ROI section is a placeholder input for the customer to replace, and is labelled as such.

## 1. Rollout phases

| Phase | Duration (typical) | Activities | Exit criteria |
|---|---|---|---|
| 0. Discovery | 1 week | Inventory agents, MCP servers, tools with side effects, knowledge sources and their ACLs; identify the first workflow (one team, one agent) | Signed-off tool list with autonomy class per tool; data-classification mapping |
| 1. Connect | 1 week | Deploy (compose or k8s) next to the agent; register MCP servers (pins created); point the agent's LLM base URL at the gateway with a team virtual key; ingest the knowledge base with ACL front matter | All tool traffic flows through `/mcp/`; pins approved; golden evaluation passes |
| 2. Observe | 1–2 weeks | Run with permissive Amber thresholds; review every BLOCK and REQUIRE_APPROVAL daily; label false positives; replay recorded runs under candidate thresholds | Benign block rate below the threshold agreed with the business owner; no unexplained blocks |
| 3. Enforce | 2 weeks | Production policy via two-person change; approvers trained; drift alerts routed to the security team's channel | Approval turnaround within the agreed SLA; Attack Lab green in the customer environment |
| 4. Scale | ongoing | Add workflows and teams; move to Postgres and multiple workers; add Redis for shared cache; monthly benchmark re-runs | Platform owned by the customer's team; runbook handed over |

## 2. Integration checklist

- [ ] Replace demo authentication with the customer's IdP (OIDC is not built in; put an authenticating proxy in front or extend `auth.py`).
- [ ] `CG_DEMO_MODE=false`, `CG_ENV=production`, external `CG_SESSION_SECRET`, `CG_AUDIT_HMAC_KEY` and checkpoint key (production refuses auto-generated keys).
- [ ] `CG_MCP_ALLOWED_ORIGINS` / `CG_MCP_ALLOWED_HOSTS` set to real hostnames.
- [ ] Egress allowlists per tool; consider `CG_SSRF_RESOLVE_DNS=true` plus an egress proxy.
- [ ] Postgres with backups; checkpoint export to write-once storage.
- [ ] Map customer roles to CausalGate roles; review who holds `approver`.

## 3. ROI model

Value comes from three sources. Each formula uses customer-supplied inputs.

**a) Analyst time saved on routine tickets**
`value_time = tickets_per_month × autonomous_share × minutes_saved_per_ticket / 60 × loaded_hourly_cost`

**b) Avoided loss from blocked bad actions**
`value_risk = expected_incidents_per_year_without_controls × average_incident_cost × reduction_factor`
`reduction_factor` should come from the customer's own Attack Lab and benchmark runs on their tools. The repository's 0% attack success on its synthetic benchmark is **not** a reduction factor for real attacks.

**c) Model spend avoided by caching and routing**
`value_cache = monthly_llm_spend × cacheable_share × measured_hit_rate`
The hit rate must be measured on the customer's traffic. The repository's cache benchmark (87.1% hit rate on a synthetic Zipf workload with *demonstration* prices) shows the mechanism, not an expected saving.

**Costs:** infrastructure (one container plus Postgres), engineering time for integration, approver time (`approvals_per_month × minutes_per_approval`), and the cost of false positives (`benign_blocks_per_month × minutes_to_resolve`).

### Worked example (hypothetical inputs, for illustration only)

| Input | Hypothetical value |
|---|---|
| Tickets per month | 10,000 |
| Share resolved autonomously within policy | 30% |
| Minutes saved per autonomous ticket | 6 |
| Loaded cost per hour | $40 |
| Approvals per month | 500 at 2 minutes each |

Time value = 10,000 × 0.30 × 6 / 60 × $40 = **$12,000 per month (hypothetical)**. Approver cost = 500 × 2 / 60 × $40 ≈ **$667 per month (hypothetical)**. These figures only illustrate the arithmetic; they are not projections for any organization.

## 4. Pilot scorecard

| Metric | Source in CausalGate |
|---|---|
| Governed tool calls / total tool calls | security events vs. agent logs |
| Decisions by outcome and reason code | Overview page; `security_decision_counts` in the evidence bundle |
| Benign blocks (labelled) | weekly review of BLOCK events |
| Drift detected → quarantined time | drift events (detection and quarantine are in the same sync) |
| Approval turnaround | `approval_requests` timestamps |
| Cache hit rate and cost per team | Gateway page; usage records |
