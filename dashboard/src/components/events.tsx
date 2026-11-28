import type { AuditEvent } from "../lib/api";
import { ACTION_LABEL, KIND_LABEL, describe, fmtMs, fmtTime, primaryFinding } from "../lib/format";

const ACTION_ICON: Record<string, string> = { block: "⛔", redact: "✂", log: "●", allow: "✓" };

// Status is never colour-only: every badge carries an icon and a word.
export function ActionBadge({ action }: { action: string }) {
  return (
    <span className={`badge badge-${action}`}>
      <span aria-hidden>{ACTION_ICON[action] ?? "•"}</span> {ACTION_LABEL[action] ?? action}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`sev sev-${severity}`}>{severity}</span>;
}

export function EventTable({ events, onSelect, selected }: {
  events: AuditEvent[];
  onSelect: (e: AuditEvent) => void;
  selected?: string;
}) {
  if (events.length === 0) return <p className="empty">No events match these filters.</p>;
  return (
    <div className="table-scroll">
      <table className="data events">
        <thead>
          <tr><th>Time</th><th>Decision</th><th>Summary</th><th>Route</th><th>Key</th><th className="num">Inspect</th><th className="num">Status</th></tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id} onClick={() => onSelect(e)} className={selected === e.id ? "selected" : ""} tabIndex={0}
              onKeyDown={(k) => k.key === "Enter" && onSelect(e)}>
              <td className="mono">{fmtTime(e.time)}</td>
              <td><ActionBadge action={e.action} /></td>
              <td>{describe(e)}</td>
              <td className="mono">{e.route}</td>
              <td className="mono dim">{e.key_id}</td>
              <td className="num mono">{fmtMs(e.inspect_ms)}</td>
              <td className="num mono">{e.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function EventDetail({ event, onClose }: { event: AuditEvent; onClose: () => void }) {
  const f = primaryFinding(event);
  return (
    <aside className="drawer" aria-label="Event detail">
      <div className="drawer-head">
        <div>
          <ActionBadge action={event.action} />
          <h3>{describe(event)}</h3>
          <p className="dim mono">{event.id}</p>
        </div>
        <button className="ghost" onClick={onClose} aria-label="Close">✕</button>
      </div>
      <dl className="kv">
        <dt>Time</dt><dd>{new Date(event.time).toLocaleString()}</dd>
        <dt>Route</dt><dd className="mono">{event.route} · {event.direction}</dd>
        {event.model && (<><dt>Model</dt><dd className="mono">{event.model}</dd></>)}
        {event.tool && (<><dt>Tool</dt><dd className="mono">{event.tool}</dd></>)}
        <dt>API key</dt><dd className="mono">{event.key_id}</dd>
        <dt>Reason</dt><dd>{event.reason || "–"}</dd>
        <dt>HTTP status</dt><dd className="mono">{event.status}</dd>
        <dt>Latency</dt>
        <dd className="mono">inspect {fmtMs(event.inspect_ms)} · detector {fmtMs(event.detector_ms)} · upstream {fmtMs(event.upstream_ms)}</dd>
      </dl>
      <h4>Findings ({event.findings.length})</h4>
      {event.findings.length === 0 && <p className="empty">No findings.</p>}
      <ul className="findings">
        {event.findings.map((x, i) => (
          <li key={i} className={x === f ? "primary" : ""}>
            <div className="finding-head">
              <b>{KIND_LABEL[x.kind] ?? x.kind}</b>
              <SeverityBadge severity={x.severity} />
            </div>
            <div className="mono dim">{x.rule}{x.score < 1 ? ` · score ${x.score.toFixed(3)}` : ""} · {x.source || "request"}</div>
            {x.preview && <code className="preview">{x.preview}</code>}
          </li>
        ))}
      </ul>
      <p className="note">Previews are masked at capture time. The audit log never stores raw credentials.</p>
    </aside>
  );
}
