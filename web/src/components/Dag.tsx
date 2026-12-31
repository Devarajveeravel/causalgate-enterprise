import { cx } from "./ui";

export interface DagNode {
  id: string;
  label: string;
  sub?: string;
  status?: string; // ALLOW | BLOCK | REQUIRE_APPROVAL | pending | completed | ...
  depends_on?: string[];
}

const statusStyle = (s?: string) => {
  const v = (s ?? "").toUpperCase();
  if (["ALLOW", "COMPLETED", "EXECUTED", "OK"].includes(v)) return { stroke: "#36c98a", fill: "rgba(10,172,35,0.10)", tag: "✓ " + v };
  if (["BLOCK", "FAILED", "BLOCKED"].includes(v)) return { stroke: "#ee5a72", fill: "rgba(220,60,61,0.12)", tag: "⛔ " + v };
  if (["REQUIRE_APPROVAL", "AWAITING_APPROVAL"].includes(v)) return { stroke: "#f2b43c", fill: "rgba(251,179,21,0.10)", tag: "⏸ " + v };
  return { stroke: "#2e3d63", fill: "rgba(22,32,58,0.9)", tag: v ? "• " + v : "• NOT RUN" };
};

/** Layered DAG layout (longest-path depth), rendered as accessible SVG. */
export function Dag({ nodes, selected, onSelect }: { nodes: DagNode[]; selected?: string; onSelect?: (id: string) => void }) {
  const depth: Record<string, number> = {};
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const visit = (id: string, guard = 0): number => {
    if (depth[id] != null) return depth[id];
    if (guard > 64) return 0;
    const deps = (byId[id]?.depends_on ?? []).filter((d) => byId[d]);
    depth[id] = deps.length ? Math.max(...deps.map((d) => visit(d, guard + 1))) + 1 : 0;
    return depth[id];
  };
  nodes.forEach((n) => visit(n.id));
  const layers: string[][] = [];
  nodes.forEach((n) => (layers[depth[n.id]] ??= []).push(n.id));
  const W = 184, H = 64, GX = 56, GY = 18;
  const pos: Record<string, { x: number; y: number }> = {};
  const maxRows = Math.max(1, ...layers.map((l) => l.length));
  layers.forEach((layer, li) => {
    const offset = ((maxRows - layer.length) * (H + GY)) / 2;
    layer.forEach((id, ri) => (pos[id] = { x: 16 + li * (W + GX), y: 16 + offset + ri * (H + GY) }));
  });
  const width = 32 + layers.length * (W + GX) - GX;
  const height = 32 + maxRows * (H + GY) - GY;
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Execution plan (scrolls horizontally)">
      <svg width={width} height={height} role="img" aria-label="Execution plan DAG" className="min-w-full">
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#3a4a73" />
          </marker>
        </defs>
        {nodes.flatMap((n) =>
          (n.depends_on ?? []).filter((d) => pos[d]).map((d) => {
            const a = pos[d], b = pos[n.id];
            const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x - 4, y2 = b.y + H / 2;
            const mx = (x1 + x2) / 2;
            return <path key={`${d}-${n.id}`} d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`} stroke="#3a4a73" strokeWidth={2} fill="none" markerEnd="url(#arrow)" />;
          }),
        )}
        {nodes.map((n) => {
          const p = pos[n.id];
          const st = statusStyle(n.status);
          const isSel = selected === n.id;
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`} onClick={() => onSelect?.(n.id)}
               className={cx(onSelect && "cursor-pointer")} role={onSelect ? "button" : undefined} aria-label={`${n.label} ${n.status ?? ""}`}>
              <rect width={W} height={H} rx={10} fill={st.fill} stroke={isSel ? "#8f9bff" : st.stroke} strokeWidth={isSel ? 2.5 : 1.5} />
              <text x={12} y={21} fill="#ebf0fa" fontSize={12.5} fontWeight={600}>{n.label}</text>
              <text x={12} y={39} fill="#aab5cd" fontSize={10.5} fontFamily="ui-monospace, monospace">{(n.sub ?? "").slice(0, 26)}</text>
              <text x={12} y={55} fill={st.stroke === "#2e3d63" ? "#6c7a9a" : st.stroke} fontSize={9.5} fontWeight={600}>{st.tag.slice(0, 28)}</text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
