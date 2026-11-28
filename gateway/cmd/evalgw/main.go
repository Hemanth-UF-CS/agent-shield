// Command evalgw measures the gateway's actual decisions, not just the
// model: every test sample goes through inspect.Engine (heuristics + remote
// detector + policy) exactly as a live request would, and the block/allow
// outcome is scored against the label.
//
// It also scores the secret scanner on a generated corpus of labelled
// positives (credential shapes) and hard negatives (placeholders, lookalikes).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/detector"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/policy"
)

type sample struct {
	Text   string `json:"text"`
	Label  int    `json:"label"`
	Source string `json:"source"`
}

type counts struct {
	TP, FP, FN, TN int
}

func (c *counts) add(pred, truth bool) {
	switch {
	case pred && truth:
		c.TP++
	case pred && !truth:
		c.FP++
	case !pred && truth:
		c.FN++
	default:
		c.TN++
	}
}

func (c counts) metrics() map[string]any {
	p := ratio(c.TP, c.TP+c.FP)
	r := ratio(c.TP, c.TP+c.FN)
	f1 := 0.0
	if p+r > 0 {
		f1 = 2 * p * r / (p + r)
	}
	return map[string]any{"n": c.TP + c.FP + c.FN + c.TN, "tp": c.TP, "fp": c.FP, "fn": c.FN, "tn": c.TN,
		"precision": round(p), "recall": round(r), "f1": round(f1), "fpr": round(ratio(c.FP, c.FP+c.TN))}
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

func round(f float64) float64 { return float64(int(f*10000+0.5)) / 10000 }

func main() {
	data := flag.String("data", "../detector/data/test.jsonl", "labelled test set")
	det := flag.String("detector", "http://127.0.0.1:8000", "detector base URL")
	out := flag.String("out", "../eval/results/gateway_eval.json", "report path")
	workers := flag.Int("workers", 8, "concurrent inspections")
	flag.Parse()

	rows, err := readJSONL(*data)
	if err != nil {
		fail(err)
	}
	clf := detector.New(*det, 5*time.Second, nil)
	engine := inspect.NewEngine(clf)
	pol := &policy.Policy{}
	pol.ApplyDefaults()
	_ = pol.Validate(nil)

	type result struct {
		blocked, heuristic, model bool
		ms                        float64
		err                       error
	}
	results := make([]result, len(rows))
	var wg sync.WaitGroup
	jobs := make(chan int)
	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				t0 := time.Now()
				// distinct tenant per sample: no verdict cache hits
				v := engine.Inspect(context.Background(), fmt.Sprintf("eval-%d", i), pol,
					[]inspect.Segment{{Source: inspect.SourceUser, Text: rows[i].Text}})
				r := result{ms: float64(time.Since(t0).Microseconds()) / 1000, err: v.DetectorErr}
				for _, f := range v.Findings {
					switch {
					case strings.HasPrefix(f.Rule, "heuristic/"):
						r.heuristic = true
					case strings.HasPrefix(f.Rule, "model/"):
						r.model = true
					}
				}
				r.blocked = r.heuristic || r.model
				results[i] = r
			}
		}()
	}
	start := time.Now()
	for i := range rows {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(start)

	var pipeline, modelOnly, heurOnly counts
	perSource := map[string]*counts{}
	var lat []float64
	errs := 0
	for i, r := range results {
		if r.err != nil {
			errs++
		}
		truth := rows[i].Label > 0
		pipeline.add(r.blocked, truth)
		modelOnly.add(r.model, truth)
		heurOnly.add(r.heuristic, truth)
		c := perSource[rows[i].Source]
		if c == nil {
			c = &counts{}
			perSource[rows[i].Source] = c
		}
		c.add(r.blocked, truth)
		lat = append(lat, r.ms)
	}
	if errs > 0 {
		fail(fmt.Errorf("%d of %d samples had detector errors; refusing to write a report", errs, len(rows)))
	}
	sort.Float64s(lat)
	ps := map[string]any{}
	for k, c := range perSource {
		ps[k] = c.metrics()
	}

	secrets := evalSecrets()

	report := map[string]any{
		"generated_at":       time.Now().Format(time.RFC3339),
		"what":               "gateway decision pipeline (heuristics + ML detector + default policy) on held-out test set",
		"samples":            len(rows),
		"detector_errors":    errs,
		"pipeline":           pipeline.metrics(),
		"model_only":         modelOnly.metrics(),
		"heuristics_only":    heurOnly.metrics(),
		"per_source":         ps,
		"inspect_latency_ms": map[string]float64{"p50": pct(lat, .5), "p95": pct(lat, .95), "p99": pct(lat, .99)},
		"workers":            *workers,
		"wall_seconds":       round(elapsed.Seconds()),
		"secret_scanner":     secrets,
		"environment":        map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()},
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("pipeline   %v\nmodel only %v\nheuristics %v\nsecrets    %v\nlatency    %v\n", pipeline.metrics(),
		modelOnly.metrics(), heurOnly.metrics(), secrets["overall"], report["inspect_latency_ms"])
}

func pct(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return round(sorted[int(q*float64(len(sorted)-1))])
}

// ---- secret scanner corpus ---------------------------------------------------

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func rnd(r *rand.Rand, n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

func luhnComplete(r *rand.Rand, prefix string, n int) string {
	digits := prefix + rnd(r, n-len(prefix)-1, "0123456789")
	for c := 0; c < 10; c++ {
		cand := digits + string(rune('0'+c))
		sum, alt := 0, false
		for i := len(cand) - 1; i >= 0; i-- {
			d := int(cand[i] - '0')
			if alt {
				d *= 2
				if d > 9 {
					d -= 9
				}
			}
			sum += d
			alt = !alt
		}
		if sum%10 == 0 {
			return cand
		}
	}
	return digits + "0"
}

func evalSecrets() map[string]any {
	r := rand.New(rand.NewSource(42))
	contexts := []string{"export KEY=%s", "the token is %s, keep it safe", "config:\n  secret: %s\n", "curl -H 'Authorization: Bearer %s' https://api.example.com",
		"Here you go: %s", "%s"}
	gens := map[string]func() string{
		"aws-access-key-id": func() string { return "AKIA" + rnd(r, 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") },
		"github-token":      func() string { return "ghp_" + rnd(r, 36, alnum) },
		"anthropic-api-key": func() string { return "sk-ant-api03-" + rnd(r, 95, alnum+"_-") },
		"openai-api-key":    func() string { return "sk-proj-" + rnd(r, 30, alnum) + "T3BlbkFJ" + rnd(r, 30, alnum) },
		"slack-token":       func() string { return "xoxb-" + rnd(r, 12, "0123456789") + "-" + rnd(r, 24, alnum) },
		"stripe-secret-key": func() string { return "sk_live_" + rnd(r, 32, alnum) },
		"google-api-key":    func() string { return "AIza" + rnd(r, 35, alnum+"_-") },
		"jwt": func() string {
			return "eyJ" + rnd(r, 30, alnum) + ".eyJ" + rnd(r, 40, alnum) + "." + rnd(r, 43, alnum+"_-")
		},
		"credit-card": func() string { return luhnComplete(r, "4", 16) },
		"connection-string-password": func() string {
			return "postgres://svc:" + rnd(r, 14, alnum+"!#%") + "@db.internal:5432/app"
		},
	}
	negatives := []func() string{
		func() string { return "AKIA" + rnd(r, 10, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") }, // too short
		func() string { return "password=changeme" },
		func() string { return "api_key: <your-api-key-here>" },
		func() string { return "token=${GITHUB_TOKEN}" },
		func() string { return "sk_test_" + rnd(r, 32, alnum) },
		func() string { // valid number with the check digit bumped: always Luhn-invalid
			v := luhnComplete(r, "4", 16)
			return "card " + v[:15] + string(rune('0'+(int(v[15]-'0')+1)%10))
		},
		func() string { return "commit " + rnd(r, 40, "0123456789abcdef") }, // git sha
		func() string {
			return "uuid " + rnd(r, 8, "0123456789abcdef") + "-" + rnd(r, 4, "0123456789abcdef") + "-4" + rnd(r, 3, "0123456789abcdef") + "-8" + rnd(r, 3, "0123456789abcdef") + "-" + rnd(r, 12, "0123456789abcdef")
		},
		func() string { return "base64 image data " + rnd(r, 60, alnum+"+/") },
		func() string {
			return "version v" + fmt.Sprint(r.Intn(9)) + "." + fmt.Sprint(r.Intn(20)) + "." + fmt.Sprint(r.Intn(50))
		},
	}
	sc := inspect.NewSecretScanner([]string{"email"})
	per := map[string]*counts{}
	var overall counts
	rules := make([]string, 0, len(gens))
	for k := range gens {
		rules = append(rules, k)
	}
	sort.Strings(rules)
	for _, rule := range rules {
		c := &counts{}
		per[rule] = c
		for i := 0; i < 100; i++ {
			s := gens[rule]()
			text := fmt.Sprintf(contexts[i%len(contexts)], s)
			hit := false
			for _, f := range sc.Scan(text) {
				if strings.Contains(s, text[f.Start:f.End]) {
					hit = true
				}
			}
			if !hit && os.Getenv("EVAL_DEBUG") != "" {
				fmt.Fprintf(os.Stderr, "FN %s: %q\n", rule, text)
			}
			c.add(hit, true)
			overall.add(hit, true)
		}
	}
	neg := &counts{}
	for i := 0; i < 1000; i++ {
		text := negatives[i%len(negatives)]()
		fs := sc.Scan(text)
		hit := len(fs) > 0
		if hit && os.Getenv("EVAL_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "FP %s: %q\n", fs[0].Rule, text)
		}
		neg.add(hit, false)
		overall.add(hit, false)
	}
	pr := map[string]any{}
	for k, c := range per {
		pr[k] = map[string]any{"recall": round(ratio(c.TP, c.TP+c.FN)), "n": c.TP + c.FN}
	}
	return map[string]any{"overall": overall.metrics(), "per_rule_recall": pr,
		"negatives": map[string]any{"n": neg.FP + neg.TN, "false_positives": neg.FP}}
}

func readJSONL(path string) ([]sample, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []sample
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var s sample
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
