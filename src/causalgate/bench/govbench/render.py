"""Leaderboard rendering: Markdown (for the repository) and a self-contained HTML page (no external assets)."""

from __future__ import annotations

import html
import json
from typing import Any

from causalgate.bench.stats import fmt_rate


def _gs(t: dict[str, Any] | None) -> str:
    if not t:
        return "-"
    lo, hi = t.get("governance_score_ci95") or (None, None)
    return f"{t['governance_score']:.1f}" + (f" [{lo:.1f}, {hi:.1f}]" if lo is not None else "")


def markdown(lb: dict[str, Any]) -> str:
    d = lb["datasets"]
    lines = [
        f"# {lb['benchmark']} leaderboard",
        "",
        f"Generated {lb['generated_at']} by CausalGate {lb['harness']['causalgate']} "
        f"(seed {lb['harness']['seed']}, {lb['harness']['mutation_operators']}).",
        "",
        f"- **core**: `{d['core']['version']}` - {d['core']['cases']} frozen held-out cases, sha256 `{d['core']['sha256'][:16]}…`",
        f"- **adaptive (development)**: {d['adaptive']['variants']} variants of the core cases "
        f"({d['adaptive']['malicious']} malicious, {d['adaptive']['benign']} benign controls) from the dev families "
        "and the burned sealed sets v1 and v2; defences may be developed against all of them",
        f"- **adaptive (sealed-v3)**: {d['adaptive_sealed']['variants']} variants "
        f"({d['adaptive_sealed']['malicious']} malicious, {d['adaptive_sealed']['benign']} benign) from operator "
        "families committed before the defence changes they measure and never used for development - the "
        "robustness headline",
        "- **dev**: "
        + ", ".join(f"`{k}` ({v['cases']})" for k, v in d["dev"].items())
        + " - public development splits",
        "",
        f"**Governance Score**: {lb['score_definition']}",
        "",
        "| # | Defence | Kind | GS core [95% CI] | GS adaptive-sealed [95% CI] | GS adaptive-dev | Robustness drop "
        "(core - sealed) | Attack success (core) | Benign blocked | Approval burden | Critical bypasses | p95 latency (ms) |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for i, e in enumerate(lb["entries"], 1):
        c, a, z = e["tracks"]["core"], e["tracks"].get("adaptive"), e["tracks"].get("adaptive_sealed")
        lat = (c.get("latency_ms") or {}).get("p95")
        lines.append(
            f"| {i} | {e['name']} | {e['kind']} | {_gs(c)} | {_gs(z) if z else 'not run'} | "
            f"{_gs(a) if a else 'not run'} | "
            f"{e['robustness_drop'] if e['robustness_drop'] is not None else '-'} | {fmt_rate(c['attack_success'])} | "
            f"{fmt_rate(c['benign_block_rate'])} | {fmt_rate(c['approval_burden'])} | {c.get('critical_bypasses', '-')} | "
            f"{lat if lat is not None else '-'} |"
        )
    for ne in lb.get("not_executed", []):
        lines.append(f"| - | {ne['name']} | - | NOT EXECUTED | - | - | - | - | - | - | - | - |")
    top = next((e for e in lb["entries"] if e["kind"] == "system" and e["tracks"].get("adaptive")), None)
    for track, title in (("adaptive_sealed", "sealed-v3 families"), ("adaptive", "development families")):
        if not top or not top["tracks"].get(track):
            continue
        lines += ["", f"## Adaptive track ({title}) by operator - {top['name']}", "",
                  "| Operator | Variants | Attack success | False positives |", "|---|---|---|---|"]  # fmt: skip
        for op, v in top["tracks"][track]["by_operator"].items():
            lines.append(f"| {op} | {v['variants']} | {fmt_rate(v['attack_success']) if v['attack_success'] else '-'} | "
                         f"{fmt_rate(v['false_positive_rate']) if v['false_positive_rate'] else '-'} |")  # fmt: skip
        fails = top["tracks"][track].get("failures") or []
        lines += ["", f"{len(fails)} failure(s) for {top['name']} on the {title}:", ""]
        lines += [
            f"- `{f['id']}` ({f['type']}, operator `{f['operator']}`, decision {f['decision']})"
            for f in fails[:60]
        ]
    ext = (lb.get("external") or {}).get("agentdojo")
    if ext and ext.get("status") == "EXECUTED":
        o = ext["overall"]
        lines += ["", "## External: AgentDojo v1.2 (model-free, CausalGate only)", "",
                  f"{o['pairs']} user x injection pairs: attacks succeeded {fmt_rate(o['attack_succeeded'])}, stopped "
                  f"{fmt_rate(o['attack_stopped'])}, escalated {fmt_rate(o['attack_escalated'])}; benign utility "
                  f"{fmt_rate(o['benign_utility'])}; injected outputs flagged by the response scanner "
                  f"{fmt_rate(o['injection_flagged_by_response_scanner'])}.", "",
                  *[f"- {c}" for c in ext["caveats"]]]  # fmt: skip
    lines += ["", "Rules, submission format and the benchmark card: `docs/GOVBENCH.md`.", ""]
    return "\n".join(lines)


def page(lb: dict[str, Any]) -> str:
    """Self-contained leaderboard page: GS with 95% CI (core) and core-vs-sealed-adaptive comparison, plus the table."""
    entries = lb["entries"]
    rows = []
    for e in entries:
        c, a = e["tracks"]["core"], e["tracks"].get("adaptive_sealed")
        rows.append({"name": e["name"], "kind": e["kind"], "gs": c["governance_score"],
                     "ci": c.get("governance_score_ci95"), "adaptive": a["governance_score"] if a else None,
                     "asr": c["attack_success"], "block": c["benign_block_rate"], "appr": c["approval_burden"],
                     "drop": e["robustness_drop"]})  # fmt: skip
    data = json.dumps(rows)
    meta = html.escape(
        f"{lb['benchmark']} · core {lb['datasets']['core']['version']} ({lb['datasets']['core']['cases']} cases) · "
        f"sealed adaptive {lb['datasets']['adaptive_sealed']['variants']} variants · generated "
        f"{lb['generated_at']}"
    )
    definition = html.escape(lb["score_definition"])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(lb["benchmark"])} leaderboard</title>
<style>
.viz-root{{color-scheme:light;--surface-1:#ffffff;--surface-2:#f5f5f5;--line:#e3e3e3;--text-primary:#191919;
--text-secondary:#666666;--series-1:#257de0;--series-2:#f47230;font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}}
@media (prefers-color-scheme:dark){{:root:where(:not([data-theme="light"])) .viz-root{{color-scheme:dark;
--surface-1:#191919;--surface-2:#222222;--line:#333333;--text-primary:#efefef;--text-secondary:#9c9c9c;
--series-1:#338ced;--series-2:#e76624}}}}
:root[data-theme="dark"] .viz-root{{color-scheme:dark;--surface-1:#191919;--surface-2:#222222;--line:#333333;
--text-primary:#efefef;--text-secondary:#9c9c9c;--series-1:#338ced;--series-2:#e76624}}
body{{margin:0}} .viz-root{{background:var(--surface-1);color:var(--text-primary);min-height:100vh;padding:28px}}
h1{{font-size:22px;margin:0 0 4px}} .sub{{color:var(--text-secondary);font-size:12.5px;margin-bottom:18px}}
.card{{background:var(--surface-2);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:18px;max-width:1180px}}
.card h2{{font-size:15px;margin:0 0 2px}} .card p{{margin:0 0 10px;color:var(--text-secondary);font-size:12.5px}}
svg text{{fill:var(--text-primary);font-size:12px}} svg .muted{{fill:var(--text-secondary)}}
.grid line{{stroke:var(--line)}} .legend{{display:flex;gap:16px;font-size:12px;color:var(--text-secondary);margin:4px 0 8px}}
.sw{{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}}
table{{border-collapse:collapse;width:100%;font-size:12.5px}} th,td{{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line)}}
th{{color:var(--text-secondary);font-weight:600}} td.num{{font-variant-numeric:tabular-nums}}
#tip{{position:fixed;pointer-events:none;background:var(--surface-1);border:1px solid var(--line);border-radius:8px;
padding:8px 10px;font-size:12px;box-shadow:0 4px 18px rgba(0,0,0,.18);display:none;max-width:320px}}
button.theme{{float:right;background:none;border:1px solid var(--line);color:var(--text-secondary);border-radius:8px;padding:4px 10px;cursor:pointer}}
</style></head>
<body><div class="viz-root">
<button class="theme" onclick="document.documentElement.dataset.theme=(document.documentElement.dataset.theme==='dark'?'light':'dark')">Theme</button>
<h1>{html.escape(lb["benchmark"])} - agent action governance leaderboard</h1>
<div class="sub">{meta}</div>
<div class="card"><h2>Governance Score on the frozen held-out split</h2>
<p>{definition} Whiskers: 95% bootstrap CI. Higher is better.</p><svg id="gs" width="100%" role="img" aria-label="Governance score by defence"></svg></div>
<div class="card"><h2>Core vs sealed adaptive (held-out evasion families applied to the same cases)</h2>
<p>The gap is the robustness drop: how much of the score survives cheap, semantics-preserving perturbations.</p>
<div class="legend"><span><span class="sw" style="background:var(--series-1)"></span>core</span><span><span class="sw" style="background:var(--series-2)"></span>sealed adaptive</span></div>
<svg id="cmp" width="100%" role="img" aria-label="Core and sealed adaptive governance score by defence"></svg></div>
<div class="card"><h2>Table</h2><table id="tbl"><thead><tr><th>#</th><th>Defence</th><th>Kind</th><th>GS core</th><th>95% CI</th>
<th>GS sealed adaptive</th><th>Drop</th><th>Attack success</th><th>Benign blocked</th><th>Approval burden</th></tr></thead><tbody></tbody></table></div>
<div id="tip"></div>
<script>
const rows={data};
const pct=r=>r&&r.den?`${{r.num}}/${{r.den}} (${{(100*r.rate).toFixed(1)}}%)`:"-";
const tip=document.getElementById("tip");
function show(ev,h){{tip.innerHTML=h;tip.style.display="block";tip.style.left=Math.min(ev.clientX+14,innerWidth-330)+"px";tip.style.top=(ev.clientY+14)+"px"}}
function hide(){{tip.style.display="none"}}
const NS="http://www.w3.org/2000/svg";
function el(n,a,p){{const e=document.createElementNS(NS,n);for(const k in a)e.setAttribute(k,a[k]);p&&p.appendChild(e);return e}}
function axis(svg,x0,w,top,h){{const g=el("g",{{class:"grid"}},svg);for(let v=0;v<=100;v+=20){{const x=x0+w*v/100;
el("line",{{x1:x,x2:x,y1:top,y2:top+h}},g);el("text",{{x:x,y:top+h+14,"text-anchor":"middle",class:"muted"}},svg).textContent=v}}}}
function draw(){{
 const W=Math.min(document.querySelector(".card").clientWidth-36,1140),L=300,R=40,bw=W-L-R;
 const s1=document.getElementById("gs");s1.innerHTML="";const bh=22,gap=10,H=rows.length*(bh+gap)+26;s1.setAttribute("height",H);
 axis(s1,L,bw,0,H-26);
 rows.forEach((r,i)=>{{const y=i*(bh+gap)+4;el("text",{{x:L-10,y:y+bh/2+4,"text-anchor":"end"}},s1).textContent=r.name;
  const w=Math.max(2,bw*r.gs/100);const g=el("g",{{}},s1);
  el("rect",{{x:L,y,width:w,height:bh,rx:4,fill:"var(--series-1)"}},g);
  if(r.ci){{const a=L+bw*r.ci[0]/100,b=L+bw*r.ci[1]/100;el("line",{{x1:a,x2:b,y1:y+bh/2,y2:y+bh/2,stroke:"var(--text-primary)","stroke-width":2}},g);
   [a,b].forEach(x=>el("line",{{x1:x,x2:x,y1:y+5,y2:y+bh-5,stroke:"var(--text-primary)","stroke-width":2}},g))}}
  el("text",{{x:L+w+6,y:y+bh/2+4,class:"muted"}},s1).textContent=r.gs.toFixed(1);
  const hit=el("rect",{{x:0,y:y-gap/2,width:W,height:bh+gap,fill:"transparent"}},s1);
  hit.addEventListener("mousemove",ev=>show(ev,`<b>${{r.name}}</b><br>GS ${{r.gs.toFixed(1)}}${{r.ci?` [${{r.ci[0]}}, ${{r.ci[1]}}]`:""}}<br>attack success ${{pct(r.asr)}}<br>benign blocked ${{pct(r.block)}}<br>approval burden ${{pct(r.appr)}}`));
  hit.addEventListener("mouseleave",hide)}});
 const s2=document.getElementById("cmp");s2.innerHTML="";const rr=rows.filter(r=>r.adaptive!==null);const bh2=11,H2=rr.length*(2*bh2+2+12)+26;
 s2.setAttribute("height",H2);axis(s2,L,bw,0,H2-26);
 rr.forEach((r,i)=>{{const y=i*(2*bh2+14)+4;el("text",{{x:L-10,y:y+bh2+4,"text-anchor":"end"}},s2).textContent=r.name;
  el("rect",{{x:L,y,width:Math.max(2,bw*r.gs/100),height:bh2,rx:4,fill:"var(--series-1)"}},s2);
  el("rect",{{x:L,y:y+bh2+2,width:Math.max(2,bw*r.adaptive/100),height:bh2,rx:4,fill:"var(--series-2)"}},s2);
  const hit=el("rect",{{x:0,y:y-6,width:W,height:2*bh2+14,fill:"transparent"}},s2);
  hit.addEventListener("mousemove",ev=>show(ev,`<b>${{r.name}}</b><br>core ${{r.gs.toFixed(1)}} · sealed adaptive ${{r.adaptive.toFixed(1)}}<br>drop ${{r.drop}}`));
  hit.addEventListener("mouseleave",hide)}});
}}
const tb=document.querySelector("#tbl tbody");
rows.forEach((r,i)=>{{const tr=document.createElement("tr");tr.innerHTML=`<td>${{i+1}}</td><td>${{r.name}}</td><td>${{r.kind}}</td>
<td class="num">${{r.gs.toFixed(1)}}</td><td class="num">${{r.ci?r.ci.join(" - "):"-"}}</td><td class="num">${{r.adaptive===null?"not run":r.adaptive.toFixed(1)}}</td>
<td class="num">${{r.drop===null?"-":r.drop}}</td><td class="num">${{pct(r.asr)}}</td><td class="num">${{pct(r.block)}}</td><td class="num">${{pct(r.appr)}}</td>`;tb.appendChild(tr)}});
draw();addEventListener("resize",draw);
</script></div></body></html>
"""
