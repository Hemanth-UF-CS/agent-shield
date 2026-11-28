import { useMemo, useRef, useState } from "react";
import type { Bucket } from "../lib/api";
import { downsample, fmtInt, fmtTime, niceMax } from "../lib/format";

// Stacked columns of decisions over time. Blocked and redacted use the
// reserved status colours and always appear with a text label in the legend
// and tooltip; allowed traffic uses the first categorical slot.
const SERIES = [
  { key: "allowed", label: "Allowed", color: "var(--series-1)" },
  { key: "redacted", label: "Redacted", color: "var(--status-serious)" },
  { key: "blocked", label: "Blocked", color: "var(--status-critical)" },
] as const;

type Row = { start: string; allowed: number; redacted: number; blocked: number; total: number };

export function DecisionTimeline({ buckets }: { buckets: Bucket[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const [table, setTable] = useState(false);
  const ref = useRef<SVGSVGElement>(null);

  const rows: Row[] = useMemo(
    () =>
      downsample(buckets, 60).map((b) => ({
        start: b.start,
        blocked: b.blocked,
        redacted: b.redacted,
        allowed: Math.max(b.total - b.blocked - b.redacted, 0),
        total: b.total,
      })),
    [buckets],
  );

  const W = 760, H = 220, padL = 40, padB = 24, padT = 8;
  const plotW = W - padL - 8, plotH = H - padB - padT;
  const ymax = niceMax(Math.max(1, ...rows.map((r) => r.total)));
  const colW = plotW / Math.max(rows.length, 1);
  const barW = Math.max(colW - 2, 1); // 2px surface gap between columns
  const y = (v: number) => padT + plotH - (v / ymax) * plotH;
  const ticks = [0, ymax / 2, ymax];

  if (table) {
    return (
      <div className="chart">
        <ChartHeader table={table} setTable={setTable} />
        <div className="table-scroll">
          <table className="data">
            <thead><tr><th>Bucket start</th><th>Allowed</th><th>Redacted</th><th>Blocked</th></tr></thead>
            <tbody>
              {rows.filter((r) => r.total > 0).map((r) => (
                <tr key={r.start}><td>{fmtTime(r.start)}</td><td>{r.allowed}</td><td>{r.redacted}</td><td>{r.blocked}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  const h = hover !== null ? rows[hover] : null;
  return (
    <div className="chart">
      <ChartHeader table={table} setTable={setTable} />
      <div className="chart-plot">
        <svg ref={ref} viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Gateway decisions over time"
          onMouseLeave={() => setHover(null)}
          onMouseMove={(e) => {
            const r = ref.current?.getBoundingClientRect();
            if (!r) return;
            const x = ((e.clientX - r.left) / r.width) * W - padL;
            const i = Math.floor(x / colW);
            setHover(i >= 0 && i < rows.length ? i : null);
          }}>
          {ticks.map((t) => (
            <g key={t}>
              <line x1={padL} x2={W - 8} y1={y(t)} y2={y(t)} className={t === 0 ? "axis" : "grid"} />
              <text x={padL - 6} y={y(t) + 4} className="tick" textAnchor="end">{fmtInt(t)}</text>
            </g>
          ))}
          {rows.map((r, i) => {
            let acc = 0;
            const x = padL + i * colW + 1;
            const segs = SERIES.map((s) => ({ ...s, v: r[s.key] })).filter((s) => s.v > 0);
            return (
              <g key={r.start} opacity={hover === null || hover === i ? 1 : 0.45}>
                {segs.map((s, j) => {
                  const top = y(acc + s.v);
                  const hgt = Math.max(y(acc) - top - (j < segs.length - 1 ? 0 : 0), 0);
                  acc += s.v;
                  const isTop = j === segs.length - 1;
                  // 1px surface gap between stacked segments; only the top end is rounded
                  return (
                    <path key={s.key} fill={s.color}
                      d={roundedTop(x, top + (isTop ? 0 : 1), barW, Math.max(hgt - (isTop ? 0 : 1), 0.5), isTop ? Math.min(4, barW / 2) : 0)} />
                  );
                })}
              </g>
            );
          })}
          {[0, Math.floor(rows.length / 2), rows.length - 1].filter((i) => rows[i]).map((i) => (
            <text key={i} x={padL + i * colW + colW / 2} y={H - 6} className="tick"
              textAnchor={i === 0 ? "start" : i === rows.length - 1 ? "end" : "middle"}>{fmtTime(rows[i].start)}</text>
          ))}
        </svg>
        {h && hover !== null && (
          <div className="tooltip" style={{ left: `${((padL + hover * colW + colW / 2) / W) * 100}%` }}>
            <div className="tooltip-title">{fmtTime(h.start)}</div>
            {SERIES.map((s) => (
              <div key={s.key} className="tooltip-row">
                <span className="swatch" style={{ background: s.color }} />
                <span>{s.label}</span><b>{fmtInt(h[s.key])}</b>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function ChartHeader({ table, setTable }: { table: boolean; setTable: (v: boolean) => void }) {
  return (
    <div className="chart-head">
      <div className="legend">
        {SERIES.map((s) => (
          <span key={s.key} className="legend-item"><span className="swatch" style={{ background: s.color }} />{s.label}</span>
        ))}
      </div>
      <button className="ghost small" onClick={() => setTable(!table)}>{table ? "Chart view" : "Table view"}</button>
    </div>
  );
}

function roundedTop(x: number, y: number, w: number, h: number, r: number): string {
  if (h <= 0) return "";
  r = Math.min(r, h);
  return `M${x},${y + h} V${y + r} Q${x},${y} ${x + r},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + h} Z`;
}

// Horizontal bars for one series (finding counts by kind or rule). Single
// series: no legend; the panel title names it, values are direct-labelled.
export function BarList({ items, label }: { items: [string, number][]; label: (k: string) => string }) {
  const max = Math.max(1, ...items.map((i) => i[1]));
  if (items.length === 0) return <p className="empty">Nothing in this window.</p>;
  return (
    <ul className="barlist">
      {items.map(([k, v]) => (
        <li key={k} title={`${label(k)}: ${fmtInt(v)}`}>
          <span className="barlist-label">{label(k)}</span>
          <span className="barlist-track"><span className="barlist-fill" style={{ width: `${(v / max) * 100}%` }} /></span>
          <span className="barlist-value">{fmtInt(v)}</span>
        </li>
      ))}
    </ul>
  );
}
