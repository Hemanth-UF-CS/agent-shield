package proxy

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/policy"
)

// streamGuard inspects streamed model output for secrets and PII before the
// client sees it.
//
// Tokens arrive a few characters at a time, so a key like "AKIA..." is split
// across many events. The guard keeps the last `holdback` bytes of each output
// channel unsent. Every credential pattern is shorter than holdback, so any
// secret that starts in the part about to be sent is already complete in the
// buffer and gets matched and redacted first. PEM private keys are longer;
// for those the guard holds from "-----BEGIN" until the END line arrives (up
// to maxHold bytes).
//
// Cost: the client sees text ~holdback bytes later than it otherwise would,
// which at typical decode speeds is a few dozen tokens. Time to first token
// rises accordingly; total time does not.
type streamGuard struct {
	scanner   *inspect.SecretScanner
	secretAct policy.Action
	piiAct    policy.Action
	holdback  int
	maxHold   int

	pending  map[string]string
	Findings []inspect.Finding
	Blocked  bool
}

const pemMarker = "-----BEGIN"

// pemEnd matches a complete END line; a partial "-----END RS" must keep
// holding, or the key body would be released one chunk early.
var pemEnd = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)

func newStreamGuard(sc *inspect.SecretScanner, p *policy.Policy) *streamGuard {
	return &streamGuard{scanner: sc, secretAct: p.Secrets.Action, piiAct: p.Secrets.PIIAction,
		holdback: 160, maxHold: 16 << 10, pending: map[string]string{}}
}

// push adds text for channel key and returns what is now safe to send.
func (g *streamGuard) push(key, text string) string {
	if g.Blocked {
		return ""
	}
	buf := g.pending[key] + text
	buf, ok := g.scan(buf, false)
	if !ok {
		return ""
	}
	cut := g.safeCut(buf)
	g.pending[key] = buf[cut:]
	return buf[:cut]
}

// flush returns everything still held for key (end of that output channel).
func (g *streamGuard) flush(key string) string {
	if g.Blocked {
		return ""
	}
	buf, ok := g.scan(g.pending[key], true)
	delete(g.pending, key)
	if !ok {
		return ""
	}
	g.recordLogged(buf)
	return buf
}

// recordLogged records log-only findings in text that is about to be sent.
// Redacted and blocked findings were already recorded by scan.
func (g *streamGuard) recordLogged(text string) {
	for _, f := range g.scanner.Scan(text) {
		f.Source = inspect.SourceResponse
		g.Findings = append(g.Findings, f)
	}
}

func (g *streamGuard) keys() []string {
	out := make([]string, 0, len(g.pending))
	for k := range g.pending {
		out = append(out, k)
	}
	return out
}

// scan redacts in place, records findings, and reports false if the policy
// says to block. Unless final, a match touching the end of the buffer is left
// alone: the token may still be arriving, and redacting its first part would
// let the rest through on the next chunk.
func (g *streamGuard) scan(buf string, final bool) (string, bool) {
	fs := g.scanner.Scan(buf)
	if len(fs) == 0 {
		return buf, true
	}
	var redact []inspect.Finding
	for _, f := range fs {
		if !final && f.End == len(buf) {
			continue
		}
		act := g.secretAct
		if f.Kind == inspect.KindPII {
			act = g.piiAct
		}
		switch act {
		case policy.ActionBlock:
			f.Source = inspect.SourceResponse
			g.Findings = append(g.Findings, f)
			g.Blocked = true
			return "", false
		case policy.ActionRedact:
			f.Source = inspect.SourceResponse
			g.Findings = append(g.Findings, f)
			redact = append(redact, f)
		case policy.ActionLog:
			// recorded when it leaves the buffer, see safeCut
		}
	}
	return inspect.Redact(buf, redact), true
}

// safeCut picks how much of buf can be sent now.
func (g *streamGuard) safeCut(buf string) int {
	cut := len(buf) - g.holdback
	if i := strings.LastIndex(buf, pemMarker); i >= 0 && !pemEnd.MatchString(buf[i:]) && len(buf)-i < g.maxHold {
		cut = min(cut, i)
	}
	if cut <= 0 {
		return 0
	}
	// do not split a logged finding (it would be seen half here, half later)
	for _, f := range g.scanner.Scan(buf) {
		if f.Start < cut && f.End > cut {
			cut = f.Start
		}
	}
	for cut > 0 && cut < len(buf) && !utf8.RuneStart(buf[cut]) {
		cut--
	}
	g.recordLogged(buf[:cut])
	return cut
}
