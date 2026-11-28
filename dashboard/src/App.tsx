import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, api, session, type AuditEvent, type Me, type Stats } from "./lib/api";
import { KIND_LABEL, describe, fmtInt, fmtMs, fmtTime, pct, topN } from "./lib/format";
import { BarList, DecisionTimeline } from "./components/charts";
import { ActionBadge, EventDetail, EventTable } from "./components/events";

const WINDOWS = [
  { v: "15m", label: "15 min" },
  { v: "1h", label: "1 hour" },
  { v: "6h", label: "6 hours" },
  { v: "24h", label: "24 hours" },
];

type Tab = "overview" | "events" | "policy";

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [authError, setAuthError] = useState("");

  const login = useCallback(async (key?: string) => {
    if (key) session.set(key);
    if (!session.get()) return;
    try {
      setMe(await api.me());
      setAuthError("");
    } catch (e) {
      session.clear();
      setAuthError(e instanceof ApiError && e.status === 401 ? "That key was not accepted." : String(e));
    }
  }, []);

  useEffect(() => {
    // Demo/screenshot convenience: #key=... signs in, then the fragment is
    // removed. Fragments never reach the server or its logs.
    const m = window.location.hash.match(/key=([^&]+)/);
    if (window.location.hash.includes("nolive")) sessionStorage.setItem("agentshield.nolive", "1");
    if (m) {
      history.replaceState(null, "", window.location.pathname + window.location.search);
      void login(decodeURIComponent(m[1]));
      return;
    }
    void login();
  }, [login]);

  if (!me) return <Login onSubmit={login} error={authError} />;
  return <Console me={me} onLogout={() => { session.clear(); setMe(null); }} />;
}

function Login({ onSubmit, error }: { onSubmit: (k: string) => void; error: string }) {
  const [key, setKey] = useState("");
  return (
    <main className="login">
      <form onSubmit={(e) => { e.preventDefault(); onSubmit(key.trim()); }}>
        <div className="brand"><Shield /> AgentShield</div>
        <h1>Security console</h1>
        <p className="dim">Sign in with an analyst or admin API key. It is kept in this tab's session storage only.</p>
        <label htmlFor="key">API key</label>
        <input id="key" type="password" autoComplete="off" placeholder="ask_…" value={key} onChange={(e) => setKey(e.target.value)} />
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" disabled={!key.trim()}>Sign in</button>
      </form>
    </main>
  );
}

function Console({ me, onLogout }: { me: Me; onLogout: () => void }) {
  const initial = (["overview", "events", "policy"] as Tab[]).find((t) => window.location.search.includes("tab=" + t));
  const [tab, setTab] = useState<Tab>(initial ?? "overview");
  const [win, setWin] = useState("1h");
  const [stats, setStats] = useState<Stats | null>(null);
  const [live, setLive] = useState<AuditEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const [breakers, setBreakers] = useState<Record<string, string>>({});
  const [err, setErr] = useState("");

  const refresh = useCallback(async () => {
    try {
      const [s, h] = await Promise.all([api.stats(win), api.health()]);
      setStats(s);
      setBreakers(h.breakers);
      setErr("");
    } catch (e) {
      setErr(String(e));
    }
  }, [win]);

  useEffect(() => {
    void refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [refresh]);

  useEffect(() => {
    // #nolive (screenshots, low-bandwidth): seed the feed from recent events
    // instead of holding an SSE connection open.
    if (sessionStorage.getItem("agentshield.nolive")) {
      api.events({ window: "1h", limit: 12 }).then(setLive).catch(() => {});
      return;
    }
    return api.stream((e) => setLive((prev) => [e, ...prev].slice(0, 50)), setConnected);
  }, []);

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand"><Shield /> AgentShield</div>
        <nav>
          {(["overview", "events", "policy"] as Tab[]).map((t) => (
            <button key={t} className={`tab ${tab === t ? "active" : ""}`} onClick={() => setTab(t)}>
              {t[0].toUpperCase() + t.slice(1)}
            </button>
          ))}
        </nav>
        <div className="who">
          <span className={`live-dot ${connected ? "on" : ""}`} aria-hidden />
          <span className="dim">{connected ? "Live" : sessionStorage.getItem("agentshield.nolive") ? "Snapshot" : "Reconnecting"}</span>
          <span className="tenant">{me.tenant}</span>
          <span className="dim">{me.role}</span>
          <button className="ghost small" onClick={onLogout}>Sign out</button>
        </div>
      </header>

      <div className="filters">
        <div className="segmented" role="group" aria-label="Time window">
          {WINDOWS.map((w) => (
            <button key={w.v} className={win === w.v ? "on" : ""} onClick={() => setWin(w.v)}>{w.label}</button>
          ))}
        </div>
        <Breakers breakers={breakers} />
      </div>

      {err && <p className="error banner">{err}</p>}
      {tab === "overview" && <Overview stats={stats} live={live} />}
      {tab === "events" && <Events win={win} />}
      {tab === "policy" && <PolicyView />}
    </div>
  );
}

function Breakers({ breakers }: { breakers: Record<string, string> }) {
  const entries = Object.entries(breakers).sort();
  if (entries.length === 0) return null;
  return (
    <div className="breakers" aria-label="Dependency health">
      {entries.map(([name, state]) => (
        <span key={name} className={`breaker breaker-${state}`} title={`Circuit ${state.replace("_", "-")}`}>
          <span aria-hidden>{state === "closed" ? "✓" : state === "open" ? "✕" : "◐"}</span>
          {name.replace("upstream:", "")} · {state === "closed" ? "healthy" : state.replace("_", "-")}
        </span>
      ))}
    </div>
  );
}

function Overview({ stats, live }: { stats: Stats | null; live: AuditEvent[] }) {
  if (!stats) return <p className="empty">Loading…</p>;
  const blocked = stats.by_action.block ?? 0;
  const redacted = stats.by_action.redact ?? 0;
  const kinds = topN(stats.by_kind, 6);
  const rules = topN(stats.by_rule, 8);
  const tools = topN(stats.top_denied_tools, 6);
  return (
    <main className="grid">
      <section className="tiles">
        <Tile label="Requests inspected" value={fmtInt(stats.total)} sub={`last ${stats.window}`} />
        <Tile label="Blocked" value={fmtInt(blocked)} sub={`${pct(blocked, stats.total)} of traffic`} />
        <Tile label="Redacted" value={fmtInt(redacted)} sub={`${pct(redacted, stats.total)} of traffic`} />
        <Tile label="Inspection p95" value={fmtMs(stats.inspect_p95_ms)} sub={`p50 ${fmtMs(stats.inspect_p50_ms)}`} />
      </section>

      <section className="panel wide">
        <h2>Decisions over time</h2>
        <DecisionTimeline buckets={stats.timeline} />
      </section>

      <section className="panel">
        <h2>Findings by type</h2>
        <BarList items={kinds} label={(k) => KIND_LABEL[k] ?? k} />
      </section>

      <section className="panel">
        <h2>Top detection rules</h2>
        <BarList items={rules} label={(k) => k} />
      </section>

      <section className="panel">
        <h2>Denied tool calls</h2>
        <BarList items={tools} label={(k) => k} />
      </section>

      <section className="panel feed">
        <h2>Live threat feed</h2>
        {live.length === 0 && <p className="empty">Waiting for traffic…</p>}
        <ul className="feed-list">
          {live.map((e) => (
            <li key={e.id}>
              <ActionBadge action={e.action} />
              <span className="feed-text">{describe(e)}</span>
              <span className="mono dim">{fmtTime(e.time)}</span>
            </li>
          ))}
        </ul>
      </section>
    </main>
  );
}

function Tile({ label, value, sub }: { label: string; value: string; sub: string }) {
  return (
    <div className="tile">
      <div className="tile-label">{label}</div>
      <div className="tile-value">{value}</div>
      <div className="tile-sub">{sub}</div>
    </div>
  );
}

function Events({ win }: { win: string }) {
  const [action, setAction] = useState("");
  const [kind, setKind] = useState("");
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [sel, setSel] = useState<AuditEvent | null>(null);
  const [q, setQ] = useState("");

  useEffect(() => {
    let stop = false;
    const load = () => api.events({ window: win, action, kind }).then((e) => !stop && setEvents(e)).catch(() => {});
    void load();
    const t = setInterval(load, 5000);
    return () => { stop = true; clearInterval(t); };
  }, [win, action, kind]);

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return events;
    return events.filter((e) => [describe(e), e.key_id, e.model, e.tool, e.reason, ...e.findings.map((f) => f.rule)]
      .some((s) => s?.toLowerCase().includes(needle)));
  }, [events, q]);

  return (
    <main className={`events-view ${sel ? "with-drawer" : ""}`}>
      <section className="panel">
        <div className="toolbar">
          <select value={action} onChange={(e) => setAction(e.target.value)} aria-label="Decision">
            <option value="">All decisions</option>
            <option value="block">Blocked</option>
            <option value="redact">Redacted</option>
            <option value="log">Logged</option>
            <option value="allow">Allowed</option>
          </select>
          <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Finding type">
            <option value="">All finding types</option>
            {Object.entries(KIND_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          <input type="search" placeholder="Search rule, key, model, tool…" value={q} onChange={(e) => setQ(e.target.value)} />
          <span className="dim">{shown.length} events</span>
        </div>
        <EventTable events={shown} onSelect={setSel} selected={sel?.id} />
      </section>
      {sel && <EventDetail event={sel} onClose={() => setSel(null)} />}
    </main>
  );
}

function PolicyView() {
  const [p, setP] = useState<Record<string, unknown> | null>(null);
  useEffect(() => { api.policy().then(setP).catch(() => setP({})); }, []);
  if (!p) return <p className="empty">Loading…</p>;
  const tools = (p.tools as Array<Record<string, unknown>> | null) ?? [];
  const inj = p.injection as Record<string, unknown>;
  const sec = p.secrets as Record<string, unknown>;
  const rl = p.rate_limit as Record<string, unknown>;
  return (
    <main className="grid">
      <section className="panel">
        <h2>Inspection</h2>
        <dl className="kv">
          <dt>Prompt injection</dt><dd><ActionBadge action={String(inj?.action)} /></dd>
          <dt>Injection in tool output</dt><dd><ActionBadge action={String(inj?.tool_output_action)} /></dd>
          <dt>Credentials</dt><dd><ActionBadge action={String(sec?.action)} /></dd>
          <dt>Personal data</dt><dd><ActionBadge action={String(sec?.pii_action)} /></dd>
          <dt>Detector outage</dt><dd>{p.detector_failure === "block" ? "Fail closed (block)" : "Heuristics only"}</dd>
          <dt>Threshold</dt><dd className="mono">{Number(inj?.threshold) > 0 ? String(inj?.threshold) : "detector default"}</dd>
        </dl>
      </section>
      <section className="panel">
        <h2>Access</h2>
        <dl className="kv">
          <dt>Models</dt><dd className="mono">{((p.models as string[]) ?? []).join(", ") || "none"}</dd>
          <dt>Rate limit</dt><dd className="mono">{String(rl?.rps)} req/s, burst {String(rl?.burst)}</dd>
          <dt>Max prompt</dt><dd className="mono">{fmtInt(Number(p.max_prompt_chars))} chars</dd>
        </dl>
      </section>
      <section className="panel wide">
        <h2>MCP tool rules <span className="dim">· first match wins, unmatched calls are denied</span></h2>
        <table className="data">
          <thead><tr><th>#</th><th>Server</th><th>Tool</th><th>Decision</th><th>Roles</th><th>Constraints</th></tr></thead>
          <tbody>
            {tools.map((t, i) => (
              <tr key={i}>
                <td className="mono">{i + 1}</td>
                <td className="mono">{String(t.server)}</td>
                <td className="mono">{String(t.tool)}</td>
                <td><ActionBadge action={t.allow ? "allow" : "block"} /></td>
                <td className="mono">{((t.roles as string[]) ?? []).join(", ") || "any"}</td>
                <td className="mono">
                  {Object.entries((t.args as Record<string, string>) ?? {}).map(([k, v]) => `${k} ~ /${v}/`).join("; ")}
                  {((t.paths as string[]) ?? []).length > 0 && ` · safe paths: ${(t.paths as string[]).join(", ")}`}
                </td>
              </tr>
            ))}
            <tr className="dim"><td>–</td><td>*</td><td>*</td><td><ActionBadge action="block" /></td><td>any</td><td>default deny</td></tr>
          </tbody>
        </table>
      </section>
    </main>
  );
}

function Shield() {
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" aria-hidden>
      <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
      <path d="m8.5 12 2.5 2.5 4.5-5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}


