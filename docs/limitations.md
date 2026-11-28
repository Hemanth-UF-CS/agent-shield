# Limitations and failure modes

## Detection limits (measured, see `eval/results/`)

- **Not perfect recall.** About 3% of attacks in the held-out test set get
  through at the default threshold. AgentShield is a layer, not a
  guarantee. Tool authorization (default deny) is the control that holds
  when detection misses.
- **German and other non-English injections** (deepset subset) have
  noticeably lower recall. The base model is English-centric.
- **Indirect injections in unfamiliar wrappers** have lower recall than
  direct ones. The eval deliberately uses held-out template families.
- **Multi-turn attacks** that spread an instruction across several messages
  are scored message by message; the model never sees them joined.
- **Adversarial suffixes** (GCG-style token strings) were not specifically
  trained against.
- **Secret scanner coverage** is limited to the formats in
  `inspect/secrets.go` plus a generic high-entropy assignment rule.
  Encoded secrets (base64 of a key) and paraphrased data are not caught.
- **The secret-scanner corpus is synthetic** (generated shapes and
  lookalikes). It is a regression check, not evidence of real-world
  precision.

## Operational failure modes

| Failure | Behaviour | Signal |
|---|---|---|
| Detector down or slow | Requests blocked (`detector_unavailable`); breaker opens after 5 failures, probes every 5 s | `agentshield_detector_errors_total`, breaker gauge, dashboard health pills |
| Upstream 5xx | Passed through; breaker opens after 5, then fast 503 for 10 s | `agentshield_upstream_seconds{status_class="5xx"}` |
| Redis down | Per-replica local limits (limit × replicas) | `agentshield_rate_limit_degraded_total` |
| Postgres down | Audit batches fail and are logged; requests continue; in-flight batch lost | `agentshield_audit_write_errors_total` |
| Audit buffer full | Events dropped, requests unaffected | `agentshield_audit_dropped_total` |
| Gateway restart | In-memory verdict cache lost (cold start costs one classification per segment); MCP sessions survive if `AGENTSHIELD_SESSION_KEY` is set | — |
| Client disconnects mid-stream | Upstream request cancelled via context; not counted against the breaker | — |

## Not implemented

- Policy editing through the API. Policies are config-as-code, reloaded on
  restart. Hot reload and a versioned policy store would be the next step.
- Key rotation, expiry and per-key scopes beyond role.
- Dashboard stats at scale: the Postgres stats query loads at most 50k rows
  per window and aggregates in Go. Production volumes need time-bucketed
  rollups (or ClickHouse) instead.
- MCP over stdio. Only the Streamable HTTP transport is proxied. Local stdio
  servers need an HTTP wrapper to sit behind the gateway.
- Response-side injection classification. Model output is scanned for
  secrets, not classified for injection, to keep streaming latency low.
- OpenAI Responses API and Realtime API dialects.
- Integration tests against real OpenAI and Anthropic endpoints. The
  dialects are tested against fakes that reproduce the documented wire
  formats, not against live provider traffic.

## Benchmark caveats

All latency numbers come from a single laptop (Apple M3, 8 GB) running the
gateway, the detector, the fake upstream and the load generator at once.
They compete for the same CPU cores, which inflates latency at higher rates.
Numbers on separate machines, or with more detector replicas, would differ.
The fake upstream answers instantly, so measured overhead is the gateway's
own cost, not end-to-end LLM latency.
