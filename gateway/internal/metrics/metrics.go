// Package metrics defines the gateway's Prometheus series.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

type M struct {
	Registry       *prometheus.Registry
	Requests       *prometheus.CounterVec   // tenant, route, action
	Findings       *prometheus.CounterVec   // tenant, kind, rule
	InspectSeconds *prometheus.HistogramVec // route, direction
	DetectorSecs   prometheus.Histogram
	DetectorErrors prometheus.Counter
	CacheHits      prometheus.Counter
	UpstreamSecs   *prometheus.HistogramVec // upstream, status_class
	RateLimited    *prometheus.CounterVec   // tenant
	RateDegraded   prometheus.Counter
	BreakerState   *prometheus.GaugeVec // name
	AuditDropped   prometheus.Counter
	AuditErrors    prometheus.Counter
	ToolDecisions  *prometheus.CounterVec // tenant, server, tool, decision
	StreamAborts   *prometheus.CounterVec // tenant, reason
}

var latencyBuckets = []float64{.0005, .001, .0025, .005, .01, .02, .035, .05, .075, .1, .15, .25, .5, 1}

func New() *M {
	r := prometheus.NewRegistry()
	r.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	f := func(c prometheus.Collector) { r.MustRegister(c) }
	m := &M{
		Registry: r,
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "agentshield_requests_total",
			Help: "Requests by tenant, route and final action."}, []string{"tenant", "route", "action"}),
		Findings: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "agentshield_findings_total",
			Help: "Detector findings."}, []string{"tenant", "kind", "rule"}),
		InspectSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "agentshield_inspect_seconds",
			Help: "Time spent inspecting (gateway overhead).", Buckets: latencyBuckets}, []string{"route", "direction"}),
		DetectorSecs: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "agentshield_detector_seconds",
			Help: "ML detector round trip.", Buckets: latencyBuckets}),
		DetectorErrors: prometheus.NewCounter(prometheus.CounterOpts{Name: "agentshield_detector_errors_total",
			Help: "Detector timeouts, errors and breaker rejections."}),
		CacheHits: prometheus.NewCounter(prometheus.CounterOpts{Name: "agentshield_verdict_cache_hits_total",
			Help: "Segments answered from the verdict cache."}),
		UpstreamSecs: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "agentshield_upstream_seconds",
			Help: "Upstream time to response headers.", Buckets: prometheus.DefBuckets}, []string{"upstream", "status_class"}),
		RateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "agentshield_rate_limited_total",
			Help: "Requests rejected by the rate limiter."}, []string{"tenant"}),
		RateDegraded: prometheus.NewCounter(prometheus.CounterOpts{Name: "agentshield_rate_limit_degraded_total",
			Help: "Rate-limit decisions made locally because Redis was unavailable."}),
		BreakerState: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "agentshield_breaker_state",
			Help: "0 closed, 1 open, 2 half-open."}, []string{"name"}),
		AuditDropped: prometheus.NewCounter(prometheus.CounterOpts{Name: "agentshield_audit_dropped_total",
			Help: "Audit events dropped because the buffer was full."}),
		AuditErrors: prometheus.NewCounter(prometheus.CounterOpts{Name: "agentshield_audit_write_errors_total",
			Help: "Failed audit batch writes."}),
		ToolDecisions: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "agentshield_tool_decisions_total",
			Help: "MCP tool authorization decisions."}, []string{"tenant", "server", "tool", "decision"}),
		StreamAborts: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "agentshield_stream_aborts_total",
			Help: "Streaming responses cut off by inspection."}, []string{"tenant", "reason"}),
	}
	for _, c := range []prometheus.Collector{m.Requests, m.Findings, m.InspectSeconds, m.DetectorSecs, m.DetectorErrors,
		m.CacheHits, m.UpstreamSecs, m.RateLimited, m.RateDegraded, m.BreakerState, m.AuditDropped, m.AuditErrors,
		m.ToolDecisions, m.StreamAborts} {
		f(c)
	}
	return m
}
