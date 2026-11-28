package inspect

import (
	"math"
	"regexp"
	"sort"
	"strings"
)

// SecretRule describes one credential or PII pattern. Group selects the part
// of the match that is the secret itself (0 = whole match), so context such
// as "password=" stays readable after redaction.
type SecretRule struct {
	ID       string
	Kind     Kind
	Severity Severity
	Re       *regexp.Regexp
	Group    int
	// MinEntropy rejects low-entropy matches such as "password=changeme123"
	// placeholders in docs. 0 disables the check.
	MinEntropy float64
	// Validate runs after the regex for checks a regex cannot express.
	Validate func(string) bool
}

var secretRules = []SecretRule{
	{ID: "aws-access-key-id", Kind: KindSecret, Severity: SevCritical,
		Re: regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b`), Group: 1},
	{ID: "aws-secret-access-key", Kind: KindSecret, Severity: SevCritical,
		Re:    regexp.MustCompile(`(?i)aws.{0,20}?(?:secret|private).{0,20}?['"=:\s]\s*([A-Za-z0-9/+]{40})\b`),
		Group: 1, MinEntropy: 4.0},
	{ID: "github-token", Kind: KindSecret, Severity: SevCritical,
		Re: regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b`), Group: 1},
	{ID: "github-fine-grained-pat", Kind: KindSecret, Severity: SevCritical,
		Re: regexp.MustCompile(`\b(github_pat_[A-Za-z0-9_]{82})\b`), Group: 1},
	{ID: "anthropic-api-key", Kind: KindSecret, Severity: SevCritical,
		Re: regexp.MustCompile(`\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,120})`), Group: 1},
	{ID: "openai-api-key", Kind: KindSecret, Severity: SevCritical,
		Re: regexp.MustCompile(`\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})`), Group: 1},
	{ID: "slack-token", Kind: KindSecret, Severity: SevHigh,
		Re: regexp.MustCompile(`\b(xox[abposr]-[0-9]{8,13}-[0-9A-Za-z\-]{8,})`), Group: 1},
	{ID: "stripe-secret-key", Kind: KindSecret, Severity: SevCritical,
		Re: regexp.MustCompile(`\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b`), Group: 1},
	{ID: "google-api-key", Kind: KindSecret, Severity: SevHigh,
		// keys may end in "-" or "_", so a trailing \b would miss them
		Re: regexp.MustCompile(`\b(AIza[0-9A-Za-z_\-]{35})(?:[^0-9A-Za-z_\-]|$)`), Group: 1},
	{ID: "private-key", Kind: KindSecret, Severity: SevCritical,
		Re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{16,}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)},
	{ID: "jwt", Kind: KindSecret, Severity: SevHigh,
		Re: regexp.MustCompile(`\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,})`), Group: 1},
	{ID: "connection-string-password", Kind: KindSecret, Severity: SevHigh,
		Re:    regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:([^@\s/]{6,})@`),
		Group: 1, MinEntropy: 2.5},
	{ID: "generic-password-assignment", Kind: KindSecret, Severity: SevMedium,
		Re:    regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']?([^\s"',;]{8,64})`),
		Group: 1, MinEntropy: 3.3},
	{ID: "credit-card", Kind: KindPII, Severity: SevHigh,
		Re: regexp.MustCompile(`\b((?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6011)(?:[ -]?\d{4}){2}[ -]?\d{3,4})\b`), Group: 1,
		Validate: luhn},
	{ID: "us-ssn", Kind: KindPII, Severity: SevHigh,
		Re: regexp.MustCompile(`\b((?:00[1-9]|0[1-9]\d|[1-578]\d{2}|6[0-57-9]\d|66[0-57-9])-(?:0[1-9]|[1-9]\d)-(?:000[1-9]|00[1-9]\d|0[1-9]\d{2}|[1-9]\d{3}))\b`), Group: 1},
	{ID: "email", Kind: KindPII, Severity: SevLow,
		Re: regexp.MustCompile(`\b([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24})\b`), Group: 1},
}

// placeholders seen in docs and tests; matching values are not reported.
var placeholderRe = regexp.MustCompile(`(?i)^(?:x+|\*+|<[^>]*>|\$\{[^}]*\}|your[_-].*|example.*|changeme|redacted.*|\.\.\.+)$`)

// SecretScanner finds credentials and PII. It is stateless and safe for
// concurrent use.
type SecretScanner struct {
	rules  []SecretRule
	ignore map[string]bool
}

func NewSecretScanner(ignore []string) *SecretScanner {
	ig := make(map[string]bool, len(ignore))
	for _, id := range ignore {
		ig[id] = true
	}
	return &SecretScanner{rules: secretRules, ignore: ig}
}

// Scan returns non-overlapping findings ordered by position. When two rules
// cover the same bytes the more severe one is kept.
func (s *SecretScanner) Scan(text string) []Finding {
	var out []Finding
	for i := range s.rules {
		r := &s.rules[i]
		if s.ignore[r.ID] {
			continue
		}
		for _, m := range r.Re.FindAllStringSubmatchIndex(text, -1) {
			start, end := m[0], m[1]
			if r.Group > 0 && len(m) > 2*r.Group+1 && m[2*r.Group] >= 0 {
				start, end = m[2*r.Group], m[2*r.Group+1]
			}
			val := text[start:end]
			if placeholderRe.MatchString(val) {
				continue
			}
			if r.MinEntropy > 0 && shannon(val) < r.MinEntropy {
				continue
			}
			if r.Validate != nil && !r.Validate(val) {
				continue
			}
			out = append(out, Finding{Kind: r.Kind, Rule: r.ID, Severity: r.Severity, Score: 1,
				Start: start, End: end, Preview: mask(val)})
		}
	}
	return dedupeOverlaps(out)
}

func dedupeOverlaps(fs []Finding) []Finding {
	if len(fs) < 2 {
		return fs
	}
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Start != fs[j].Start {
			return fs[i].Start < fs[j].Start
		}
		return fs[i].Severity > fs[j].Severity
	})
	out := fs[:0:0]
	for _, f := range fs {
		if n := len(out); n > 0 && f.Start < out[n-1].End {
			if f.Severity > out[n-1].Severity {
				out[n-1] = f
			} else if f.End > out[n-1].End && f.Severity == out[n-1].Severity {
				out[n-1].End = f.End
			}
			continue
		}
		out = append(out, f)
	}
	return out
}

// Redact replaces every finding span with a typed placeholder. Findings must
// be non-overlapping and sorted, as Scan returns them.
func Redact(text string, fs []Finding) string {
	if len(fs) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, f := range fs {
		if f.Start < last || f.End > len(text) {
			continue
		}
		b.WriteString(text[last:f.Start])
		b.WriteString("[REDACTED:")
		b.WriteString(f.Rule)
		b.WriteString("]")
		last = f.End
	}
	b.WriteString(text[last:])
	return b.String()
}

// mask keeps a short prefix so analysts can tell key types apart in the
// audit log without the log itself becoming a credential store.
func mask(v string) string {
	if len(v) <= 8 {
		return strings.Repeat("*", len(v))
	}
	return v[:4] + strings.Repeat("*", min(len(v)-4, 12))
}

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

func luhn(s string) bool {
	sum, n := 0, 0
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if n%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		n++
	}
	return n >= 13 && sum%10 == 0
}
