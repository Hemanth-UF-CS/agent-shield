# Threat model

Method: STRIDE over the data flows in [architecture.md](architecture.md).
Scope is the gateway and its own dependencies. The upstream LLM and MCP
servers are outside the trust boundary; the gateway treats their output as
untrusted.

## Assets

| Asset | Why it matters |
|---|---|
| Upstream API keys | Held only by the gateway. Clients never see them. |
| Credentials and PII in prompts and tool output | Must not reach third-party model providers, or leave through model output |
| Tool capabilities (delete repo, send email, shell) | A hijacked agent can do real damage through them |
| Audit log | Evidence for incident response; must be complete, tenant-isolated, and must not itself leak secrets |
| Tenant policies | Tampering would disable controls |

## Trust boundaries

1. Client → gateway (authenticated by API key)
2. Gateway → detector, Redis, Postgres (internal network, NetworkPolicy)
3. Gateway → upstream LLM / MCP server (external, untrusted responses)
4. Model ↔ tool output (the core AI-specific boundary: data that reaches
   the model as text can act as instructions)

## Threats and mitigations

| # | STRIDE | Threat | Mitigation | Residual risk |
|---|---|---|---|---|
| T1 | Tampering | **Direct prompt injection**: user text overrides system instructions | ML classifier + heuristics on user segments; block by default | Novel phrasing below threshold (test recall 96–97%) |
| T2 | Tampering | **Indirect injection**: instructions planted in a web page, file or tool result | Tool and `tool_result` segments classified as untrusted; MCP tool output withheld if flagged | Recall on held-out indirect templates is lower than direct (see eval) |
| T3 | Elevation | **Tool abuse** by a hijacked agent (delete, exfiltrate, path traversal) | Default-deny ordered tool rules, role checks, anchored argument regex, safe-relative-path checks; denied tools hidden from `tools/list` | Allowed tools can still be misused within their constraints |
| T4 | Info disclosure | **Secrets in prompts** sent to third-party models | Secret scanner on every segment; redact (default) or block before forwarding | Unknown credential formats; generic rule needs entropy ≥ 3.3 |
| T5 | Info disclosure | **Secrets in model output** (memorised or echoed) | Streaming guard with hold-back buffer; redact or terminate stream | Secrets longer than the hold-back other than PEM blocks |
| T6 | Info disclosure | **Exfiltration through tool arguments** | Arguments scanned for credentials before the MCP call | Encoded or paraphrased data (base64, spelled out) |
| T7 | Spoofing | Stolen or guessed gateway key | SHA-256 at rest, constant-time compare including unknown-id path, per-key audit attribution, per-tenant rate limits | No key expiry or rotation API yet |
| T8 | Info disclosure | Cross-tenant data access through the admin API | Tenant from principal only; Postgres RLS (FORCE); tests for both layers | Platform-level super-admin view does not exist by design |
| T9 | Spoofing | MCP session hijack across tenants | Session ids HMAC-bound to (tenant, server); forged or foreign ids get 404 | Same-tenant session reuse across keys is allowed |
| T10 | DoS | Detector outage or slowness used to bypass inspection | Fail-closed by default; 250 ms timeout; circuit breaker; per-tenant `heuristics` mode is an explicit opt-in | Fail-closed turns detector outages into availability incidents (by design) |
| T11 | DoS | Request floods, oversized bodies, giant prompts | GCRA rate limit, 2 MiB body cap, per-tenant prompt char cap, SSE line cap, bounded queues | Redis outage widens limits to N× (documented) |
| T12 | Tampering | Obfuscation (fullwidth letters, zero-width chars, whitespace) | NFKC normalisation and zero-width stripping before heuristics | Model sees raw text; adversarial suffixes not specifically defended |
| T13 | Repudiation | Actions without a record | Every decision audited with key id, route, findings, latency | Audit drops under extreme backpressure are counted, not prevented |
| T14 | Info disclosure | Audit log leaks secrets | Previews masked to 4 characters at capture | — |
| T15 | Tampering | Policy typo silently disables a control | Strict YAML (unknown fields rejected), validation of every action and pattern at startup | — |

## Out of scope

- Content-safety classification (toxicity, self-harm). This is a security
  gateway, not a moderation API.
- Attacks on the upstream model provider itself.
- Side channels in the model's own outputs (e.g. steganography).
- Supply-chain attacks on the base model weights. The base model and
  datasets are pinned to commit SHAs, but not independently audited.

## Security testing scope

All adversarial testing in this repository runs against local fake
upstreams (`gateway/internal/fake`) and public datasets. No test or demo
targets a real third-party system. Example domains use RFC 2606 reserved
names.
