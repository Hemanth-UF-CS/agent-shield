// Typed client for the gateway admin API. The key lives in sessionStorage
// only: it is gone when the tab closes and never written to localStorage.

export type Action = "allow" | "log" | "redact" | "block";

export interface Finding {
  kind: string;
  rule: string;
  severity: "low" | "medium" | "high" | "critical";
  score: number;
  segment: number;
  source: string;
  start: number;
  end: number;
  preview?: string;
}

export interface AuditEvent {
  id: string;
  time: string;
  tenant: string;
  key_id: string;
  route: string;
  direction: string;
  model?: string;
  tool?: string;
  action: Action;
  reason?: string;
  findings: Finding[];
  inspect_ms: number;
  detector_ms: number;
  upstream_ms: number;
  status: number;
  client_ip?: string;
  request_bytes: number;
}

export interface Bucket {
  start: string;
  total: number;
  blocked: number;
  redacted: number;
}

export interface Stats {
  window: string;
  total: number;
  by_action: Record<string, number>;
  by_kind: Record<string, number>;
  by_rule: Record<string, number>;
  by_route: Record<string, number>;
  timeline: Bucket[];
  inspect_p50_ms: number;
  inspect_p95_ms: number;
  top_denied_tools: Record<string, number>;
}

export interface Me {
  tenant: string;
  key_id: string;
  role: string;
}

const KEY = "agentshield.key";

export const session = {
  get: () => sessionStorage.getItem(KEY) ?? "",
  set: (k: string) => sessionStorage.setItem(KEY, k),
  clear: () => sessionStorage.removeItem(KEY),
};

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function get<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: { Authorization: `Bearer ${session.get()}` } });
  if (!res.ok) {
    let msg = res.statusText;
    try {
      msg = (await res.json()).error?.message ?? msg;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, msg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  me: () => get<Me>("/admin/api/me"),
  stats: (window: string) => get<Stats>(`/admin/api/stats?window=${encodeURIComponent(window)}`),
  events: (q: { window: string; action?: string; kind?: string; limit?: number }) => {
    const p = new URLSearchParams({ window: q.window, limit: String(q.limit ?? 200) });
    if (q.action) p.set("action", q.action);
    if (q.kind) p.set("kind", q.kind);
    return get<{ events: AuditEvent[] }>(`/admin/api/events?${p}`).then((r) => r.events);
  },
  policy: () => get<Record<string, unknown>>("/admin/api/policy"),
  health: () => get<{ breakers: Record<string, string> }>("/admin/api/health"),
  // EventSource cannot send headers; the gateway accepts ?key= on this one
  // endpoint only.
  stream: (onEvent: (e: AuditEvent) => void, onState: (open: boolean) => void) => {
    const es = new EventSource(`/admin/api/stream?key=${encodeURIComponent(session.get())}`);
    es.addEventListener("audit", (m) => onEvent(JSON.parse((m as MessageEvent).data)));
    es.onopen = () => onState(true);
    es.onerror = () => onState(false);
    return () => es.close();
  },
};
