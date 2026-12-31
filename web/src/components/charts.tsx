import { Bar, BarChart, CartesianGrid, Cell, LabelList, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

// Categorical slots (dark steps) validated on the #111a30 card surface - see web/README in docs/TESTING.md.
export const SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#36c98a"];
export const STATUS = { good: "#36c98a", warn: "#f2b43c", serious: "#f3935f", crit: "#ee5a72" };

const tooltipStyle = {
  contentStyle: { background: "#0d1426", border: "1px solid #2e3d63", borderRadius: 10, fontSize: 12, color: "#ebf0fa" },
  labelStyle: { color: "#aab5cd", marginBottom: 4 },
  itemStyle: { color: "#ebf0fa", padding: 0 },
  cursor: { fill: "rgba(34,211,238,0.06)", stroke: "#8f9bff", strokeOpacity: 0.3 },
};

export function GroupedBars({ data, keys, labels, height = 260, unit = "", colors = SERIES, max, valueLabels = false }: {
  data: Record<string, unknown>[]; keys: string[]; labels?: Record<string, string>; height?: number; unit?: string; colors?: string[]; max?: number; valueLabels?: boolean;
}) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: valueLabels ? 18 : 8, right: 8, left: -12, bottom: 0 }} barGap={2} barCategoryGap="22%">
        <CartesianGrid vertical={false} strokeDasharray="0" />
        <XAxis dataKey="name" tickLine={false} axisLine={{ stroke: "#2e3d63" }} interval={0} />
        <YAxis tickLine={false} axisLine={false} unit={unit} domain={[0, max ?? "auto"]} />
        <Tooltip {...tooltipStyle} formatter={(v: unknown, n: unknown) => [`${Number(v).toFixed(1)}${unit}`, labels?.[String(n)] ?? String(n)]} />
        {keys.length > 1 && <Legend wrapperStyle={{ fontSize: 12, color: "#aab5cd" }} formatter={(v: string) => labels?.[v] ?? v} />}
        {keys.map((k, i) => (
          <Bar key={k} dataKey={k} fill={colors[i % colors.length]} radius={[4, 4, 0, 0]} maxBarSize={36} stroke="#111a30" strokeWidth={2}>
            {valueLabels && <LabelList dataKey={k} position="top" fill="#aab5cd" fontSize={10} formatter={(v: unknown) => `${Number(v).toFixed(0)}${unit}`} />}
          </Bar>
        ))}
      </BarChart>
    </ResponsiveContainer>
  );
}

export function StatusBars({ data, height = 220 }: { data: { name: string; value: number; tone: keyof typeof STATUS }[]; height?: number }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} layout="vertical" margin={{ top: 4, right: 24, left: 8, bottom: 0 }}>
        <CartesianGrid horizontal={false} />
        <XAxis type="number" tickLine={false} axisLine={false} allowDecimals={false} />
        <YAxis type="category" dataKey="name" tickLine={false} axisLine={false} width={128} />
        <Tooltip {...tooltipStyle} />
        <Bar dataKey="value" radius={[0, 4, 4, 0]} maxBarSize={22} label={{ position: "right", fill: "#aab5cd", fontSize: 11 }}>
          {data.map((d) => <Cell key={d.name} fill={STATUS[d.tone]} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}

export function Timeline({ data, keys, labels, height = 240, colors }: {
  data: Record<string, unknown>[]; keys: string[]; labels?: Record<string, string>; height?: number; colors: string[];
}) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="label" tickLine={false} axisLine={{ stroke: "#2e3d63" }} minTickGap={24} />
        <YAxis tickLine={false} axisLine={false} allowDecimals={false} />
        <Tooltip {...tooltipStyle} formatter={(v: unknown, n: unknown) => [String(v), labels?.[String(n)] ?? String(n)]} />
        <Legend wrapperStyle={{ fontSize: 12 }} formatter={(v: string) => labels?.[v] ?? v} />
        {keys.map((k, i) => (
          <Line key={k} type="monotone" dataKey={k} stroke={colors[i]} strokeWidth={2} dot={{ r: 4, strokeWidth: 2, stroke: "#111a30" }} activeDot={{ r: 5 }} />
        ))}
      </LineChart>
    </ResponsiveContainer>
  );
}
