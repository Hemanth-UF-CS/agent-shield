import { describe as suite, expect, it } from "vitest";
import type { AuditEvent } from "./api";
import { describe, downsample, fmtMs, niceMax, pct, primaryFinding, topN } from "./format";

const base: AuditEvent = {
  id: "1", time: "2026-01-01T00:00:00Z", tenant: "t", key_id: "k", route: "chat", direction: "request",
  model: "gpt-4o", action: "allow", findings: [], inspect_ms: 1, detector_ms: 1, upstream_ms: 1, status: 200,
  request_bytes: 10,
};

suite("format", () => {
  it("niceMax rounds up to 1/2/5 steps", () => {
    expect(niceMax(0)).toBe(1);
    expect(niceMax(7)).toBe(10);
    expect(niceMax(13)).toBe(20);
    expect(niceMax(420)).toBe(500);
    expect(niceMax(1000)).toBe(1000);
  });

  it("pct handles zero and tiny values", () => {
    expect(pct(1, 0)).toBe("0%");
    expect(pct(1, 4000)).toBe("<0.1%");
    expect(pct(1, 4)).toBe("25.0%");
  });

  it("fmtMs picks precision by magnitude", () => {
    expect(fmtMs(0.42)).toBe("0.42 ms");
    expect(fmtMs(12.34)).toBe("12.3 ms");
    expect(fmtMs(250.4)).toBe("250 ms");
  });

  it("downsample preserves totals", () => {
    const b = Array.from({ length: 60 }, (_, i) => ({ start: String(i), total: 2, blocked: 1, redacted: 0 }));
    const d = downsample(b, 25);
    expect(d.length).toBeLessThanOrEqual(25);
    expect(d.reduce((s, x) => s + x.total, 0)).toBe(120);
    expect(d.reduce((s, x) => s + x.blocked, 0)).toBe(60);
  });

  it("primaryFinding prefers severity then score", () => {
    const e = { ...base, findings: [
      { kind: "pii", rule: "email", severity: "low", score: 1, segment: 0, source: "user", start: 0, end: 1 },
      { kind: "prompt_injection", rule: "model", severity: "high", score: 0.9, segment: 0, source: "user", start: 0, end: 1 },
    ] } as AuditEvent;
    expect(primaryFinding(e)?.kind).toBe("prompt_injection");
  });

  it("describe summarises blocks and tool calls", () => {
    const blocked = { ...base, action: "block", tool: "repo/delete_repository", reason: "denied by rule" } as AuditEvent;
    expect(describe(blocked)).toBe("Blocked on tool repo/delete_repository (denied by rule)");
    expect(describe(base)).toBe("Clean request to gpt-4o");
  });

  it("topN sorts by count then name", () => {
    expect(topN({ b: 2, a: 2, c: 5 }, 2)).toEqual([["c", 5], ["a", 2]]);
  });
});
