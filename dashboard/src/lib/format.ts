import type { AuditEvent, Bucket, Finding } from "./api";

export const KIND_LABEL: Record<string, string> = {
  prompt_injection: "Prompt injection",
  jailbreak: "Jailbreak",
  secret: "Credential",
  pii: "Personal data",
  detector_unavailable: "Detector unavailable",
};

export const ACTION_LABEL: Record<string, string> = {
  allow: "Allowed",
  log: "Logged",
  redact: "Redacted",
  block: "Blocked",
};

export function fmtInt(n: number): string {
  return new Intl.NumberFormat("en-US").format(Math.round(n));
}

export function fmtMs(n: number): string {
  if (!Number.isFinite(n)) return "–";
  if (n < 1) return `${n.toFixed(2)} ms`;
  if (n < 100) return `${n.toFixed(1)} ms`;
  return `${Math.round(n)} ms`;
}

export function pct(part: number, whole: number): string {
  if (whole <= 0) return "0%";
  const v = (100 * part) / whole;
  return v > 0 && v < 0.1 ? "<0.1%" : `${v.toFixed(1)}%`;
}

export function fmtTime(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/** The finding that best explains an event: highest severity, then score. */
export function primaryFinding(e: AuditEvent): Finding | undefined {
  const rank = { low: 1, medium: 2, high: 3, critical: 4 } as const;
  return [...e.findings].sort((a, b) => rank[b.severity] - rank[a.severity] || b.score - a.score)[0];
}

/** Human summary for a row in the live feed. */
export function describe(e: AuditEvent): string {
  const f = primaryFinding(e);
  const target = e.tool ? `tool ${e.tool}` : e.model ? e.model : e.route;
  if (e.action === "block") {
    if (f) return `${KIND_LABEL[f.kind] ?? f.kind} blocked on ${target}`;
    return `Blocked on ${target}${e.reason ? ` (${e.reason})` : ""}`;
  }
  if (e.action === "redact") return `${e.findings.length} sensitive value${e.findings.length === 1 ? "" : "s"} redacted on ${target}`;
  if (f) return `${KIND_LABEL[f.kind] ?? f.kind} logged on ${target}`;
  return `Clean request to ${target}`;
}

/** Collapse buckets to at most `max` columns so bars stay at least a few px wide. */
export function downsample(buckets: Bucket[], max: number): Bucket[] {
  if (buckets.length <= max) return buckets;
  const k = Math.ceil(buckets.length / max);
  const out: Bucket[] = [];
  for (let i = 0; i < buckets.length; i += k) {
    const group = buckets.slice(i, i + k);
    out.push({
      start: group[0].start,
      total: group.reduce((s, b) => s + b.total, 0),
      blocked: group.reduce((s, b) => s + b.blocked, 0),
      redacted: group.reduce((s, b) => s + b.redacted, 0),
    });
  }
  return out;
}

/** A tidy y-axis maximum: 1, 2 or 5 times a power of ten. */
export function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

export function topN(rec: Record<string, number>, n: number): [string, number][] {
  return Object.entries(rec)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, n);
}
