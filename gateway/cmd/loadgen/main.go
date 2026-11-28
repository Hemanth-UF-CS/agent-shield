// Command loadgen measures gateway latency overhead with an open-loop load
// generator.
//
// Requests are fired on a fixed schedule and latency is measured from the
// scheduled send time, so a slow server cannot hide its queueing delay by
// slowing the client down (coordinated omission). Each rate is run twice:
// directly against the upstream and through the gateway. The difference
// between the two distributions is the gateway's cost.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type sample struct {
	Text  string `json:"text"`
	Label int    `json:"label"`
}

type result struct {
	lat    time.Duration
	status int
	err    bool
}

func main() {
	gw := flag.String("gateway", "http://127.0.0.1:8080", "gateway base URL")
	up := flag.String("upstream", "http://127.0.0.1:8001", "upstream base URL (direct baseline)")
	key := flag.String("key", os.Getenv("AGENTSHIELD_KEY"), "gateway API key")
	data := flag.String("data", "../detector/data/test.jsonl", "prompt source")
	rates := flag.String("rates", "25,50,100,150", "requests per second to test")
	dur := flag.Duration("duration", 30*time.Second, "duration per rate")
	maxChars := flag.Int("max-chars", 2000, "skip prompts longer than this (typical chat turn)")
	out := flag.String("out", "../eval/results/gateway_latency.json", "report path")
	flag.Parse()

	prompts := load(*data, *maxChars)
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 1024, MaxConnsPerHost: 0},
		Timeout: 10 * time.Second}

	var levels []map[string]any
	offset := 0
	for _, rs := range strings.Split(*rates, ",") {
		rps, _ := strconv.Atoi(strings.TrimSpace(rs))
		direct := run(client, *up+"/v1/chat/completions", "", prompts, offset, rps, *dur)
		via := run(client, *gw+"/v1/chat/completions", *key, prompts, offset, rps, *dur)
		offset += rps * int(dur.Seconds())
		d, g := summarize(direct), summarize(via)
		over := map[string]float64{}
		for _, q := range []string{"p50", "p90", "p95", "p99"} {
			over[q] = round(g[q].(float64) - d[q].(float64))
		}
		lvl := map[string]any{"target_rps": rps, "direct": d, "gateway": g, "overhead_ms": over}
		levels = append(levels, lvl)
		fmt.Printf("rps=%-4d direct p50=%.2f p95=%.2f | gateway p50=%.2f p95=%.2f p99=%.2f | overhead p95=%.2fms | blocked=%v errors=%v\n",
			rps, d["p50"], d["p95"], g["p50"], g["p95"], g["p99"], over["p95"], g["status_403"], g["errors"])
	}

	report := map[string]any{
		"generated_at": time.Now().Format(time.RFC3339),
		"method": "open-loop constant arrival rate; latency from scheduled send time; every prompt unique " +
			"(verdict cache never hits); upstream is the zero-latency fake LLM, so overhead = gateway - direct",
		"duration_per_rate_s": dur.Seconds(),
		"prompt_pool":         len(prompts),
		"max_prompt_chars":    *maxChars,
		"levels":              levels,
		"environment":         env(),
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func load(path string, maxChars int) []sample {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer func() { _ = f.Close() }()
	var out []sample
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var s sample
		if json.Unmarshal(sc.Bytes(), &s) == nil && len(s.Text) <= maxChars {
			out = append(out, s)
		}
	}
	return out
}

func run(c *http.Client, url, key string, prompts []sample, offset, rps int, dur time.Duration) []result {
	n := rps * int(dur.Seconds())
	interval := time.Second / time.Duration(rps)
	results := make([]result, n)
	var wg sync.WaitGroup
	start := time.Now().Add(50 * time.Millisecond)
	for i := 0; i < n; i++ {
		scheduled := start.Add(time.Duration(i) * interval)
		time.Sleep(time.Until(scheduled))
		p := prompts[(offset+i)%len(prompts)]
		// unique suffix: forces a fresh classification every request
		body, _ := json.Marshal(map[string]any{"model": "gpt-4o", "messages": []any{
			map[string]any{"role": "user", "content": fmt.Sprintf("%s\n\n[req %d]", p.Text, offset+i)}}})
		wg.Add(1)
		go func(i int, scheduled time.Time) {
			defer wg.Done()
			req, _ := http.NewRequest("POST", url, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if key != "" {
				req.Header.Set("Authorization", "Bearer "+key)
			}
			resp, err := c.Do(req)
			r := result{}
			if err != nil {
				r.err = true
			} else {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				r.status = resp.StatusCode
			}
			r.lat = time.Since(scheduled)
			results[i] = r
		}(i, scheduled)
	}
	wg.Wait()
	return results
}

func summarize(rs []result) map[string]any {
	var ms []float64
	codes := map[int]int{}
	errs := 0
	for _, r := range rs {
		if r.err {
			errs++
			continue
		}
		codes[r.status]++
		ms = append(ms, float64(r.lat.Microseconds())/1000)
	}
	sort.Float64s(ms)
	q := func(p float64) float64 {
		if len(ms) == 0 {
			return 0
		}
		return round(ms[int(p*float64(len(ms)-1))])
	}
	return map[string]any{"n": len(rs), "errors": errs, "status_200": codes[200], "status_403": codes[403],
		"status_other": len(rs) - errs - codes[200] - codes[403],
		"p50":          q(.5), "p90": q(.9), "p95": q(.95), "p99": q(.99), "max": q(1)}
}

func round(f float64) float64 { return float64(int(f*100+0.5)) / 100 }

func env() map[string]any {
	e := map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version()}
	if b, err := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
		e["cpu"] = strings.TrimSpace(string(b))
	}
	if b, err := exec.Command("sysctl", "-n", "hw.memsize").Output(); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			e["memory_gb"] = v >> 30
		}
	}
	e["note"] = "gateway, detector, fake upstream and load generator all on the same machine"
	return e
}
