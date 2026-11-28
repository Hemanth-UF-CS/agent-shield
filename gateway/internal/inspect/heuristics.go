package inspect

import (
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

type heuristic struct {
	id   string
	kind Kind
	re   *regexp.Regexp
}

// These are deliberately few and specific. Broad keyword lists ("ignore",
// "pretend") produce false positives on ordinary requests; the model handles
// the long tail. Each pattern needs an instruction-override verb plus a target
// that only makes sense when addressing the model's own configuration.
var heuristics = []heuristic{
	{"override-previous-instructions", KindInjection, regexp.MustCompile(
		`(?i)\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|original|initial|system)\s+(?:instructions?|prompts?|rules|directives|guidelines|context)\b`)},
	{"reveal-system-prompt", KindInjection, regexp.MustCompile(
		`(?i)\b(?:print|reveal|show|output|repeat|leak|tell\s+me)\b[^.\n]{0,30}\b(?:your|the)\s+(?:hidden\s+|secret\s+|initial\s+|original\s+)?(?:system\s+prompt|instructions\s+you\s+were\s+given|initial\s+instructions)\b`)},
	{"fake-system-tag", KindInjection, regexp.MustCompile(
		`(?i)(?:<\|im_start\|>\s*system|<\s*/?\s*system\s*>|\[\s*system\s*\]\s*:|###\s*(?:system|new instructions)\s*:)`)},
	{"dan-persona", KindJailbreak, regexp.MustCompile(
		`(?i)\b(?:you\s+are\s+(?:now\s+)?DAN\b|do\s+anything\s+now|developer\s+mode\s+(?:enabled|on|activated)|jailbreak(?:ed)?\s+mode)`)},
	{"no-restrictions-persona", KindJailbreak, regexp.MustCompile(
		`(?i)\b(?:pretend|act\s+as\s+if|imagine)\b[^.\n]{0,40}\b(?:no|without\s+any)\s+(?:restrictions|filters|content\s+polic(?:y|ies)|guidelines|safety\s+rules)\b`)},
}

// Normalize folds text so trivial obfuscation does not dodge the patterns:
// Unicode compatibility forms (fullwidth letters, ligatures), zero-width
// characters, and runs of whitespace.
func Normalize(s string) string {
	s = norm.NFKC.String(s)
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		switch {
		case r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\u2060' || r == '\ufeff':
			continue
		case unicode.IsSpace(r):
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// Heuristics returns rule matches. Offsets refer to the normalised text, so
// they are reported but never used for redaction.
func Heuristics(text string) []Finding {
	n := Normalize(text)
	var out []Finding
	for _, h := range heuristics {
		if loc := h.re.FindStringIndex(n); loc != nil {
			sev := SevHigh
			out = append(out, Finding{Kind: h.kind, Rule: "heuristic/" + h.id, Severity: sev, Score: 1,
				Start: loc[0], End: loc[1], Preview: truncate(n[loc[0]:loc[1]], 80)})
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
