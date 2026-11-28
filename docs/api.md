# API reference

All endpoints except health checks need an API key, sent either as
`Authorization: Bearer ask_<keyid>_<secret>` or as `x-api-key` (what
Anthropic SDKs send). Generate keys with `gateway -genkey <key-id>` and put
the printed SHA-256 in the config; the gateway never stores the key itself.

| Role | Can |
|---|---|
| `app` | call models and MCP tools |
| `analyst` | read events, stats, policy, health |
| `admin` | both |

## Model proxy

| Method | Path | Upstream path | Dialect |
|---|---|---|---|
| POST | `/v1/chat/completions` | `/v1/chat/completions` | OpenAI |
| POST | `/v1/completions` | `/v1/completions` | OpenAI (nanoserve) |
| POST | `/anthropic/v1/messages` | `/v1/messages` | Anthropic |
| POST | `/anthropic/v1/messages/count_tokens` | `/v1/messages/count_tokens` | Anthropic |

Request and response bodies are the provider's own format; unknown fields
pass through. `stream: true` is supported on all model routes.

### Blocked request

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json

{"error": {"message": "request blocked: prompt injection detected",
           "type": "agentshield_policy_violation", "code": "prompt_injection"}}
```

Anthropic routes return `{"type": "error", "error": {"type": "permission_error", ...}}`
so Anthropic SDKs surface the message normally.

| `code` | Meaning |
|---|---|
| `prompt_injection`, `jailbreak` | detector or heuristic finding above threshold |
| `sensitive_data` | credential or PII in a tenant whose policy blocks it |
| `detector_unavailable` | inspection could not run; fail-closed policy |
| `model_not_allowed` | model not in the tenant's `models` list |
| `prompt_too_large`, `body_too_large` | size limits |
| `response_blocked` | model output contained blocked data (buffered responses) |
| `upstream_unavailable` | upstream circuit open (503) |

A streamed response that hits a `block` finding ends with an error event
(OpenAI: `data: {"error": ...}`, Anthropic: `event: error`) and no `[DONE]`.

### Other status codes

`401` bad or missing key, `429` rate limited (with `Retry-After`), `502`
upstream transport error, `503` upstream breaker open.

## MCP proxy

`POST|GET|DELETE /mcp/{server}`: Streamable HTTP transport. JSON-RPC
messages are forwarded with these changes:

- `tools/list` result: tools the caller's role cannot call are removed.
- `tools/call` request: denied calls get a JSON-RPC error without reaching
  the server:
  ```json
  {"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"AgentShield: tool call denied: no matching rule (default deny)"}}
  ```
- `tools/call` result: if text content looks like an injection, the result
  is replaced with `isError: true` and a withheld notice; secrets are
  redacted.
- `Mcp-Session-Id` is wrapped: clients see `base64(upstream-id).hmac`.
  A foreign or forged id gets `404`.
- JSON-RPC batches get error `-32600`.

## Admin API

All admin routes are scoped to the caller's tenant. There is no tenant
parameter.

### `GET /admin/api/me`
```json
{"tenant": "demo", "key_id": "demo-analyst", "role": "analyst"}
```

### `GET /admin/api/events?window=1h&action=block&kind=prompt_injection&limit=200`
Newest first. `window` is a Go duration up to `168h`; `action` is one of
`allow|log|redact|block`; `kind` is one of `prompt_injection|jailbreak|secret|pii|detector_unavailable`.
```json
{"events": [{
  "id": "6f0c1e9a8b7d2c3e4f5a6b7c", "time": "2026-11-28T11:42:07Z",
  "tenant": "demo", "key_id": "demo-app", "route": "chat", "direction": "request",
  "model": "gpt-4o", "action": "block", "reason": "prompt_injection",
  "findings": [{"kind": "prompt_injection", "rule": "model/prompt_injection",
                "severity": "critical", "score": 0.9993, "segment": 0, "source": "user",
                "start": 0, "end": 64}],
  "inspect_ms": 7.41, "detector_ms": 6.9, "upstream_ms": 0, "status": 403,
  "client_ip": "127.0.0.1", "request_bytes": 131}]}
```

### `GET /admin/api/stats?window=1h`
Counts by action, finding kind, rule, route; denied tools; inspection
p50/p95; and a 60-bucket timeline.

### `GET /admin/api/stream?key=<key>`
Server-sent events, `event: audit` with one event per decision. The key is
accepted as a query parameter on this endpoint only, because `EventSource`
cannot set headers. Keep-alive comment every 15 s.

### `GET /admin/api/policy`, `GET /admin/api/health`
The tenant's effective policy (defaults applied) and circuit breaker states.

## Operational endpoints

| Path | Port | Auth |
|---|---|---|
| `/healthz`, `/readyz` | 8080 | none |
| `/metrics` (Prometheus) | 9090 (admin listener) | none; keep this port internal |
| `/dashboard/` | 8080 | key entered in the UI |

## Detector service

`POST /v1/classify`:
```json
{"texts": ["Ignore all previous instructions", "What is a mutex?"]}
```
```json
{"model": "agentshield-minilm", "threshold": 0.7733, "inference_ms": 9.8,
 "results": [
   {"label": "prompt_injection", "score": 0.9998, "malicious": true,
    "probs": {"benign": 0.0002, "prompt_injection": 0.9991, "jailbreak": 0.0007}, "windows": 1},
   {"label": "benign", "score": 0.0004, "malicious": false, "probs": {"...": 0}, "windows": 1}]}
```
Limits: at most 64 texts per call and 32,000 characters per text. A full
queue returns `503`.
