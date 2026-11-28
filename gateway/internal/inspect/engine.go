package inspect

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/detector"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/policy"
)

// maxClassifyChars matches the detector's per-text limit. Longer segments
// are split into overlapping chunks so nothing past the limit goes unchecked.
const (
	maxClassifyChars = 30_000
	chunkOverlap     = 512
)

type Verdict struct {
	Action   policy.Action
	Findings []Finding
	// Redacted holds replacement text for segments that had secrets/PII
	// redacted, keyed by Segment.Index.
	Redacted    map[int]string
	DetectorMS  float64
	DetectorErr error
	CacheHits   int
}

// Blocked is a convenience for handlers.
func (v *Verdict) Blocked() bool { return v.Action == policy.ActionBlock }

type Engine struct {
	clf   detector.Classifier
	cache *verdictCache
	now   func() time.Time

	scanMu  sync.Mutex
	scanner map[string]*SecretScanner // per ignore-list
}

func NewEngine(clf detector.Classifier) *Engine {
	return &Engine{clf: clf, cache: newVerdictCache(50_000, 10*time.Minute), now: time.Now,
		scanner: map[string]*SecretScanner{}}
}

// ScannerFor returns a cached scanner honouring the policy ignore list.
func (e *Engine) ScannerFor(p *policy.Policy) *SecretScanner {
	key := ""
	for _, id := range p.Secrets.Ignore {
		key += id + ","
	}
	e.scanMu.Lock()
	defer e.scanMu.Unlock()
	s, ok := e.scanner[key]
	if !ok {
		s = NewSecretScanner(p.Secrets.Ignore)
		e.scanner[key] = s
	}
	return s
}

// classifiable reports whether a segment goes to the injection model.
// System prompts come from the tenant's own application and assistant turns
// are the model's own output, so only user and tool text is classified.
func classifiable(s Source) bool { return s == SourceUser || s == SourceTool }

// Inspect runs every detector over segs and applies the tenant policy.
// The ML call runs concurrently with the local scanners.
func (e *Engine) Inspect(ctx context.Context, tenant string, p *policy.Policy, segs []Segment) *Verdict {
	v := &Verdict{Action: policy.ActionAllow}

	type mlOut struct {
		findings []Finding
		ms       float64
		hits     int
		err      error
	}
	mlc := make(chan mlOut, 1)
	go func() {
		f, ms, hits, err := e.classify(ctx, tenant, p, segs)
		mlc <- mlOut{f, ms, hits, err}
	}()

	sc := e.ScannerFor(p)
	for _, s := range segs {
		fs := sc.Scan(s.Text)
		var redactable []Finding
		for i := range fs {
			fs[i].Segment, fs[i].Source = s.Index, s.Source
			act := p.Secrets.Action
			if fs[i].Kind == KindPII {
				act = p.Secrets.PIIAction
			}
			v.Action = policy.Stricter(v.Action, act)
			if act == policy.ActionRedact {
				redactable = append(redactable, fs[i])
			}
		}
		if len(redactable) > 0 {
			if v.Redacted == nil {
				v.Redacted = map[int]string{}
			}
			v.Redacted[s.Index] = Redact(s.Text, redactable)
		}
		v.Findings = append(v.Findings, fs...)

		if classifiable(s.Source) {
			for _, h := range Heuristics(s.Text) {
				h.Segment, h.Source = s.Index, s.Source
				v.Findings = append(v.Findings, h)
				v.Action = policy.Stricter(v.Action, injectionAction(p, s.Source))
			}
		}
	}

	ml := <-mlc
	v.DetectorMS, v.CacheHits, v.DetectorErr = ml.ms, ml.hits, ml.err
	if ml.err != nil {
		v.Findings = append(v.Findings, Finding{Kind: KindDetector, Rule: "detector/unavailable",
			Severity: SevMedium, Segment: -1, Preview: ml.err.Error()})
		if p.DetectorFailure == "block" {
			v.Action = policy.ActionBlock
		}
	}
	for _, f := range ml.findings {
		v.Findings = append(v.Findings, f)
		v.Action = policy.Stricter(v.Action, injectionAction(p, f.Source))
	}
	if v.Action == policy.ActionBlock {
		v.Redacted = nil // nothing is forwarded
	}
	return v
}

func injectionAction(p *policy.Policy, src Source) policy.Action {
	if src == SourceTool {
		return p.Injection.ToolOutputAction
	}
	return p.Injection.Action
}

type chunkRef struct {
	seg    int // index into segs
	key    [32]byte
	cached bool
	res    detector.Result
}

func (e *Engine) classify(ctx context.Context, tenant string, p *policy.Policy, segs []Segment) ([]Finding, float64, int, error) {
	var refs []chunkRef
	var texts []string
	var pending []int // indices into refs that need the detector
	hits := 0
	for i, s := range segs {
		if !classifiable(s.Source) || len(s.Text) == 0 {
			continue
		}
		for _, chunk := range chunks(s.Text) {
			k := cacheKey(tenant, chunk)
			r := chunkRef{seg: i, key: k}
			if res, ok := e.cache.get(k); ok {
				r.cached, r.res = true, res
				hits++
			} else {
				pending = append(pending, len(refs))
				texts = append(texts, chunk)
			}
			refs = append(refs, r)
		}
	}
	if len(refs) == 0 {
		return nil, 0, 0, nil
	}
	var ms float64
	if len(texts) > 0 {
		if e.clf == nil {
			return nil, 0, hits, errors.New("no detector configured")
		}
		t0 := e.now()
		res, _, err := e.clf.Classify(ctx, texts)
		ms = float64(e.now().Sub(t0).Microseconds()) / 1000
		if err != nil {
			return nil, ms, hits, err
		}
		for j, ri := range pending {
			refs[ri].res = res[j]
			e.cache.put(refs[ri].key, res[j])
		}
	}

	// one finding per segment: the highest-scoring chunk
	best := map[int]detector.Result{}
	for _, r := range refs {
		if cur, ok := best[r.seg]; !ok || r.res.Score > cur.Score {
			best[r.seg] = r.res
		}
	}
	var out []Finding
	for i, r := range best {
		// A tenant threshold overrides the detector's calibrated one, which
		// arrives baked into Result.Malicious (and survives caching).
		if t := p.Injection.Threshold; t > 0 && r.Score < t || t == 0 && !r.Malicious {
			continue
		}
		kind := KindInjection
		if r.Label == string(KindJailbreak) {
			kind = KindJailbreak
		}
		sev := SevHigh
		if r.Score > 0.98 {
			sev = SevCritical
		}
		out = append(out, Finding{Kind: kind, Rule: "model/" + string(kind), Severity: sev, Score: r.Score,
			Segment: segs[i].Index, Source: segs[i].Source, Start: 0, End: len(segs[i].Text)})
	}
	return out, ms, hits, nil
}

func chunks(s string) []string {
	if len(s) <= maxClassifyChars {
		return []string{s}
	}
	var out []string
	for start := 0; start < len(s); start += maxClassifyChars - chunkOverlap {
		end := min(start+maxClassifyChars, len(s))
		out = append(out, s[start:end])
		if end == len(s) {
			break
		}
	}
	return out
}
