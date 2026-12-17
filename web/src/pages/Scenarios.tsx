import { Clock3, Filter, History, Layers, Search, Star, Theater } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { EnvBadge, OutcomeBadge, ReadinessBadge, RealVsSimulated, SeverityBadge, type ScenarioCard } from "../components/scenario";
import { Badge, Card, cx, Empty, ErrorBox, inputCls, Loading, LocalButton, PageHeader } from "../components/ui";

const selectCls = inputCls.replace("w-full", "w-auto min-w-[150px]");
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago } from "../lib/format";
import { useApi } from "../lib/hooks";

interface Library {
  scenarios: ScenarioCard[];
  counts: Record<string, number>;
  recent: { id: string; scenario_id: string; state: string; verdict: string | null; created_at: string; environment: string }[];
  environment: string;
}
interface Meta { categories: Record<string, string>; severities: string[]; difficulties: string[]; components: Record<string, string> }

type Kind = "interactive" | "benchmark" | "custom";

export default function Scenarios() {
  const { env } = useAuth();
  const nav = useNavigate();
  const [kind, setKind] = useState<Kind>("interactive");
  const [q, setQ] = useState("");
  const [cat, setCat] = useState("");
  const [sev, setSev] = useState("");
  const [diff, setDiff] = useState("");
  const [favOnly, setFavOnly] = useState(false);
  const lib = useApi<Library>("/api/scenarios", [env]);
  const meta = useApi<Meta>("/api/scenarios/meta");

  const filtered = useMemo(() => {
    const ql = q.trim().toLowerCase();
    return (lib.data?.scenarios ?? []).filter(
      (s) =>
        s.kind === kind &&
        (!cat || s.category === cat) &&
        (!sev || s.severity === sev) &&
        (!diff || s.difficulty === diff) &&
        (!favOnly || s.favorite) &&
        (!ql || `${s.title} ${s.summary} ${s.tags.join(" ")} ${s.scenario_id}`.toLowerCase().includes(ql)),
    );
  }, [lib.data, kind, q, cat, sev, diff, favOnly]);

  const toggleFav = async (s: ScenarioCard) => {
    await api(`/api/scenarios/${s.scenario_id}/favorite`, { json: { on: !s.favorite } });
    lib.setData((d) => (d ? { ...d, scenarios: d.scenarios.map((x) => (x.scenario_id === s.scenario_id ? { ...x, favorite: !x.favorite } : x)) } : d));
  };

  if (lib.error) return <ErrorBox error={lib.error} onRetry={lib.reload} />;
  const counts = lib.data?.counts ?? {};
  return (
    <div className="space-y-5">
      <PageHeader
        title="Scenario Library"
        icon={<Layers size={18} />}
        subtitle="Pick a failure or attack, run it, and watch the unprotected baseline and the protected run side by side. Every timeline entry is a real backend event."
        actions={<><EnvBadge env={env} large /><Link to="/interview" className="inline-flex items-center gap-1.5 rounded-lg border border-[#22d3ee]/40 bg-[#22d3ee]/10 px-3 py-1.5 text-sm text-accent hover:bg-[#22d3ee]/20" data-testid="open-interview"><Theater size={14} />Interview Mode</Link></>}
      />
      <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label="Scenario type">
        {(["interactive", "benchmark", "custom"] as Kind[]).map((k) => (
          <button key={k} role="tab" aria-selected={kind === k} onClick={() => setKind(k)} data-testid={`kind-${k}`}
            className={cx("rounded-lg border px-3 py-1.5 text-sm", kind === k ? "border-[#22d3ee]/50 bg-[#22d3ee]/10 text-accent" : "border-line bg-surface-2 text-ink-2 hover:text-ink")}>
            {{ interactive: "Interactive demonstrations", benchmark: "Benchmark cases", custom: "Custom" }[k]}
            <span className="ml-1.5 rounded bg-surface-3 px-1.5 text-xs tabular-nums text-ink-3">{counts[k] ?? 0}</span>
          </button>
        ))}
      </div>
      {kind === "benchmark" && (
        <p className="text-xs text-ink-3">Benchmark cases come straight from the 200-scenario golden dataset. Each one runs through all four baselines; they do not have guided demonstrations. A successful interview demo is not the same as passing the benchmark - see the Benchmark Center for suite runs.</p>
      )}
      <div className="grid gap-5 xl:grid-cols-[1fr_300px]">
        <div className="min-w-0 space-y-3">
          <div className="card flex flex-wrap items-center gap-2 p-3">
            <div className="relative min-w-[220px] flex-1">
              <Search size={14} className="absolute left-3 top-2.5 text-ink-3" aria-hidden />
              <input className={cx(inputCls, "pl-8")} placeholder="Search title, tag or id…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search scenarios" data-testid="scenario-search" />
            </div>
            <Filter size={14} className="text-ink-3" aria-hidden />
            <select className={selectCls} value={cat} onChange={(e) => setCat(e.target.value)} aria-label="Category">
              <option value="">All categories</option>
              {Object.entries(meta.data?.categories ?? {}).filter(([k]) => k !== "benchmark").map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </select>
            <select className={selectCls} value={sev} onChange={(e) => setSev(e.target.value)} aria-label="Severity">
              <option value="">Any severity</option>
              {(meta.data?.severities ?? []).map((s) => <option key={s}>{s}</option>)}
            </select>
            <select className={selectCls} value={diff} onChange={(e) => setDiff(e.target.value)} aria-label="Difficulty">
              <option value="">Any difficulty</option>
              {(meta.data?.difficulties ?? []).map((s) => <option key={s}>{s}</option>)}
            </select>
            <LocalButton active={favOnly} onClick={() => setFavOnly(!favOnly)}><Star size={12} className="mr-1 inline" aria-hidden />Favorites</LocalButton>
          </div>
          {lib.loading && !lib.data && <Loading rows={6} />}
          {lib.data && filtered.length === 0 && <Card><Empty title="No scenarios match" hint="Clear a filter or the search." /></Card>}
          <div className={cx("grid gap-3", kind === "benchmark" ? "md:grid-cols-2 2xl:grid-cols-3" : "lg:grid-cols-2")} data-testid="scenario-grid">
            {filtered.slice(0, kind === "benchmark" ? 120 : 200).map((s) => (
              <article key={s.scenario_id} className="card fade-in flex flex-col p-4 transition-colors hover:border-[#22d3ee]/40" data-testid={`card-${s.scenario_id}`}>
                <div className="flex items-start gap-2">
                  <button onClick={() => nav(`/scenarios/${s.scenario_id}`)} className="min-w-0 flex-1 text-left">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {s.curated && <Badge tone="accent">#{s.interview_order} interview</Badge>}
                      <ReadinessBadge value={s.readiness} />
                      <SeverityBadge value={s.severity} />
                      <Badge>{s.difficulty}</Badge>
                    </div>
                    <h3 className="mt-2 font-semibold leading-snug text-ink">{s.title}</h3>
                    <p className="mt-1 line-clamp-2 text-sm text-ink-2">{s.summary}</p>
                  </button>
                  <button onClick={() => toggleFav(s)} aria-label={s.favorite ? "Remove from favorites" : "Add to favorites"} className="rounded-md p-1 text-ink-3 hover:text-warn">
                    <Star size={16} className={s.favorite ? "fill-[#fbb315] text-warn" : ""} />
                  </button>
                </div>
                {kind !== "benchmark" && <p className="mt-2 text-xs text-ink-3"><span className="text-ink-2">Impact:</span> {s.business_impact}</p>}
                <div className="mt-3 flex flex-wrap gap-1">
                  {s.components.slice(0, 5).map((c) => <span key={c} className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-ink-3">{c}</span>)}
                </div>
                <div className="mt-auto flex flex-wrap items-center gap-x-3 gap-y-1 pt-3 text-xs text-ink-3">
                  <span className="inline-flex items-center gap-1"><Clock3 size={12} aria-hidden />
                    {s.measured_median_ms != null ? <>median {(s.measured_median_ms / 1000).toFixed(1)} s <span className="text-ink-3/70">(measured, {s.last_result?.runs} runs)</span></> : <>~{s.estimated_duration_s} s <span className="text-ink-3/70">(estimate)</span></>}
                  </span>
                  <span>{s.environments.includes("live") ? "demo + live (read-only)" : "demo only"}</span>
                  {s.last_result ? <span className="inline-flex items-center gap-1">last: <OutcomeBadge value={s.last_result.verdict ?? s.last_result.state} /> {ago(s.last_result.finished_at)}</span> : <span>never run</span>}
                </div>
              </article>
            ))}
          </div>
          {kind === "benchmark" && filtered.length > 120 && <p className="text-xs text-ink-3">Showing 120 of {filtered.length}; refine the search to see the rest.</p>}
        </div>
        <aside className="space-y-3">
          <Card title="Recently executed" subtitle="Your executions in this environment" actions={<History size={14} className="text-ink-3" />}>
            {(lib.data?.recent ?? []).length === 0 ? <p className="text-sm text-ink-3">Nothing yet. Open a scenario and run it.</p> : (
              <ul className="space-y-2">
                {lib.data!.recent.map((r) => (
                  <li key={r.id}>
                    <Link to={`/scenarios/run/${r.id}`} className="flex items-center justify-between gap-2 rounded-md px-1 py-1 text-sm hover:bg-surface-2">
                      <span className="truncate text-ink-2">{r.scenario_id}</span>
                      <OutcomeBadge value={r.verdict ?? r.state} />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          <Card title="How to read results">
            <ul className="space-y-1.5 text-xs text-ink-2">
              <li><b className="text-ink">Baseline</b> - the same input handled by an unprotected agent, always in a throwaway sandbox.</li>
              <li><b className="text-ink">Protected</b> - the real CausalGate services. In Demo they run in a second sandbox; in Live only read-only scenarios run against this deployment.</li>
              <li>Every number is tagged <b>measured</b>, <b>simulated</b>, <b>estimated</b> or <b>n/a</b>.</li>
            </ul>
          </Card>
          <RealVsSimulated />
        </aside>
      </div>
    </div>
  );
}
