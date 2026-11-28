# Architecture

AgentShield sits between AI applications and the things they talk to: model
APIs (OpenAI-compatible, Anthropic) and tool servers (MCP). Every request and
response passes through one Go process that authenticates the caller, applies
the tenant's policy, inspects text with three detectors, and records an audit
event.

```mermaid
flowchart LR
    subgraph Clients
        A[Agent / IDE<br/>Claude Code, VoiceCoder]
        B[Backend service]
    end
    subgraph AgentShield
        G[Gateway<br/>Go]
        D[Detector<br/>FastAPI + PyTorch]
        R[(Redis<br/>rate limits)]
        P[(Postgres<br/>audit, RLS)]
        UI[Dashboard<br/>React]
    end
    subgraph Upstreams
        L[LLM APIs<br/>nanoserve, OpenAI, Anthropic]
        M[MCP servers]
    end
    A -- "/v1/*, /anthropic/v1/*" --> G
    A -- "/mcp/{server}" --> G
    B --> G
    G -- classify --> D
    G -- GCRA script --> R
    G -- batched inserts --> P
    G --> L
    G --> M
    UI -- "admin API + SSE" --> G
    Prom[Prometheus] -- /metrics --> G
    Prom --> D
```

## Request path

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant D as Detector
    participant U as Upstream
    C->>G: POST /v1/chat/completions (Bearer ask_...)
    G->>G: authenticate key (SHA-256, constant time)
    G->>G: rate limit (Redis GCRA, shared by replicas)
    G->>G: parse body, extract segments by role
    par local scanners
        G->>G: secrets + PII (regex, entropy, Luhn)
        G->>G: injection heuristics (normalised text)
    and remote model
        G->>D: classify user + tool segments (cache misses only)
        D-->>G: score, label per segment
    end
    G->>G: merge findings with tenant policy (strictest wins)
    alt block
        G-->>C: 403 with reason code
    else allow / redact
        G->>U: forward (redacted body, upstream key injected)
        U-->>G: SSE stream
        loop each delta
            G->>G: stream guard: scan, redact, hold back 160 bytes
            G-->>C: safe prefix
        end
    end
    G-)G: audit event (async, batched)
```

## Components

### Gateway (`gateway/`)

| Package | Responsibility |
|---|---|
| `config` | YAML loading, env-resolved secrets, strict validation (unknown keys rejected) |
| `auth` | API keys → principal (tenant, key, role); role → permission table |
| `policy` | Per-tenant policy, default-deny model and tool authorization |
| `inspect` | Secret scanner, heuristics, ML client fan-out, verdict cache, policy merge |
| `detector` | HTTP client for the Python service, behind a circuit breaker |
| `proxy` | OpenAI and Anthropic dialects, upstream forwarding, streaming guard |
| `mcp` | Streamable-HTTP MCP proxy: tool authz, listing filter, output inspection, session binding |
| `ratelimit` | GCRA in Redis Lua, local fallback |
| `breaker` | Consecutive-failure breaker with half-open probes |
| `audit` | Async batched logger, memory and Postgres stores, live hub |
| `server` | Routing, middleware, admin API, dashboard hosting |
| `app` | Builds everything from a `Config`; shared by `main` and the e2e tests |

The gateway is stateless apart from caches. Rate-limit state lives in Redis,
audit in Postgres, and MCP sessions are encoded into the session id itself
(HMAC), so any replica can serve any request.

### Detector (`detector/`)

A fine-tuned `all-MiniLM-L6-v2` (22M parameters) with a three-way head:
benign, prompt injection, jailbreak. The service exposes `POST /v1/classify`
and batches concurrent requests dynamically (up to 32 texts or 4 ms). Long
texts are split into overlapping 256-token windows and the most malicious
window decides, so an injection at the end of a long document is not
truncated away.

### Dashboard (`dashboard/`)

A React single-page app served by the gateway at `/dashboard/`. It uses the
admin API with an analyst or admin key and subscribes to the live SSE stream.
It has no chart library; charts are SVG written for this app.

## Data model

```mermaid
erDiagram
    TENANT ||--o{ API_KEY : has
    TENANT ||--|| POLICY : has
    TENANT ||--o{ AUDIT_EVENT : produces
    API_KEY ||--o{ AUDIT_EVENT : "authenticated"
    AUDIT_EVENT ||--o{ FINDING : contains
    POLICY ||--o{ TOOL_RULE : "ordered list"
    AUDIT_EVENT {
        text id PK
        timestamptz ts
        text tenant "RLS key"
        text action "allow|log|redact|block"
        jsonb findings "kind, rule, severity, masked preview"
        float inspect_ms
    }
```

Findings store a masked preview (first four characters), never the raw
value. The audit log cannot become a credential store.

## Multi-tenancy

Isolation is enforced at three layers:

1. **Application.** Admin handlers take the tenant from the authenticated
   principal. No endpoint accepts a tenant parameter.
2. **Database.** `audit_events` has `FORCE ROW LEVEL SECURITY` with a
   policy on `current_setting('app.tenant')`, set per transaction. A query
   that forgets its `WHERE tenant =` still returns only the caller's rows.
   The test suite checks this by querying another tenant's rows inside an
   RLS context.
3. **Caches and sessions.** The verdict cache key includes the tenant
   (no cross-tenant timing signal). MCP session ids are HMAC-bound to
   tenant and server.

## Scaling

- Gateway: CPU-bound on JSON handling and regex; horizontally scaled behind
  a Service with an HPA on CPU. No sticky sessions needed.
- Detector: CPU-bound on inference; scaled separately. Micro-batching
  amortises per-call overhead under load. One replica handles roughly
  100–150 short prompts per second on an M3 (see `eval/results/`).
- Redis: one GCRA script call per request. A single Redis instance handles
  far more than the detector can.
- Postgres: batched inserts (200 rows or 250 ms). Dashboard stats read at
  most 50k rows per window; beyond that, rollups would be needed (see
  [limitations](limitations.md)).
