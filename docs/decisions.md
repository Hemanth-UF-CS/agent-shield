# Engineering decisions and trade-offs

## 1. Fail closed when the detector is unavailable

**Decision.** If the ML detector times out, errors or its breaker is open,
the request is blocked (`detector_unavailable`). Tenants can opt into
`detector_failure: heuristics`, which falls back to local rules.

**Why.** An attacker who can slow the detector (large inputs, floods) would
otherwise switch inspection off. Fail-open makes the security control only
as available as its least reliable dependency.

**Cost.** Detector outages become availability incidents. Mitigations: a
circuit breaker (fast failure, half-open probes), separate HPA for the
detector, and the heuristics opt-in for low-risk tenants.

## 2. Rate limiting fails open to local limits

**Decision.** If Redis is unreachable, each replica enforces the limit
locally.

**Why.** Rate limiting is a cost and abuse control, not a security
boundary. Failing closed here would let a Redis blip take down every
tenant. With N replicas the effective limit becomes up to N times the
configured rate during the outage. That is exposed as
`agentshield_rate_limit_degraded_total`.

Inspection and authorization never fail open; rate limiting does. The two
rules differ on purpose.

## 3. Go gateway, Python detector

The proxy path is network- and parsing-bound and needs predictable tail
latency under high concurrency. Go's net/http, goroutines and low GC pauses
suit it. Inference needs PyTorch and Hugging Face tooling. Keeping them as
separate services lets each scale on its own and keeps the model swappable.
The cost is one extra network hop (about 0.3 ms locally) and a
cross-language contract, which is pinned by a fake detector in the Go e2e
tests and the FastAPI schema on the Python side.

## 4. A small fine-tuned encoder, not an LLM judge

A 22M-parameter MiniLM classifier runs in about 6 ms p50 on CPU for a chat
turn. An LLM-as-judge would add hundreds of milliseconds and per-request
cost, and could itself be prompt-injected. The trade-off is less semantic
depth: paraphrased or multi-turn attacks are harder for a small model (see
limitations).

**Rejected: int8 dynamic quantization.** Measured on this machine, it
lowered F1 (0.968 → 0.954) and raised p95 latency (13.7 → 21.7 ms) on
1,500 test samples. fp32 stays.

## 5. Threshold calibrated on validation for ≤ 2% FPR

The threshold is the lowest score keeping validation false positives under
2%, chosen without looking at the test split. A security gateway that
blocks legitimate users gets turned off, so false-positive rate is treated
as a first-class constraint, not a by-product of maximising F1. Tenants can
override the threshold.

## 6. Streaming: hold back 160 bytes instead of buffering the whole response

**Options.** (a) Buffer the full response, then scan: simple, but destroys
streaming UX. (b) Scan each chunk alone: misses secrets split across chunks.
(c) Hold back a tail at least as long as the longest secret pattern: sends
everything else immediately.

Option (c) was chosen. Invariant: if a secret starts in the part being sent,
it is complete in the buffer, because it is shorter than the hold-back.
Two edge cases found by tests and fixed:

- A variable-length key (`{80,120}`) could match a prefix of a key still
  arriving. Matches touching the buffer end are now deferred.
- A PEM block is longer than the hold-back, so the guard holds from
  `-----BEGIN` until a complete END line (16 KiB cap).

Cost: about 40 tokens of extra time-to-first-token. Total time is unchanged.

## 7. Verdict cache keyed by tenant and text hash

Chat APIs resend the whole history every turn, so a 20-turn agent session
would classify turn 1 twenty times. A sharded LRU (50k entries, 10 minute
TTL) answers repeats. The tenant is part of the key so one tenant cannot
probe, through timing, whether another tenant sent a text.

## 8. MCP sessions bound by HMAC instead of a session table

Wrapping the upstream session id as `base64(sid).HMAC(tenant, server, sid)`
makes the session token self-validating. No shared store is needed, any
replica can serve it, and a token from another tenant fails verification.
Cost: the session key must be shared across replicas (a Kubernetes Secret).

## 9. JSON-RPC batches rejected

The 2025-06-18 MCP revision dropped batching. Supporting it would mean
partially forwarding a batch when some calls are denied, and merging
responses. That complexity buys nothing for current clients.

## 10. Generic JSON handling for API bodies

Bodies are decoded to `map[string]any`, not typed structs. Unknown fields
(new API parameters, vendor extensions) pass through untouched, so the
gateway does not break when providers add features. Cost: more allocation
than typed decoding. The load benchmark shows it is not the bottleneck.

## 11. Audit writes never block requests

Events go through a 10k bounded channel to a batch writer. When full,
events are dropped and counted (`agentshield_audit_dropped_total`). The
alternative, back-pressuring live traffic on the audit database, couples
user-facing latency to Postgres health. A compliance-critical deployment
could flip this to "block when audit is unavailable". That is a deliberate
policy choice, not a default.

## 12. Hand-written SVG charts in the dashboard

The dashboard needs one stacked column chart and bar lists. A chart library
would add 100–300 KB for that. The whole bundle is 52 KB gzipped.
