// Package inspect decides what to do with text passing through the gateway.
//
// Three detectors feed one verdict:
//   - SecretScanner: regex + entropy + checksum rules for credentials and PII.
//   - Heuristics: a few high-precision injection phrases, evaluated locally in
//     microseconds. They catch the obvious cases even when the ML detector is
//     down and give analysts a readable reason next to the model score.
//   - Classifier: the remote transformer model (see detector/).
//
// The Engine merges findings with the tenant policy; the strictest action wins.
package inspect

type Kind string

const (
	KindSecret    Kind = "secret"
	KindPII       Kind = "pii"
	KindInjection Kind = "prompt_injection"
	KindJailbreak Kind = "jailbreak"
	KindDetector  Kind = "detector_unavailable"
)

type Severity int

const (
	SevLow Severity = iota + 1
	SevMedium
	SevHigh
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevLow:
		return "low"
	case SevMedium:
		return "medium"
	case SevHigh:
		return "high"
	case SevCritical:
		return "critical"
	}
	return "unknown"
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Source records where a piece of text came from. Tool output and retrieved
// documents are untrusted input to the model even though no user typed them.
type Source string

const (
	SourceSystem    Source = "system"
	SourceUser      Source = "user"
	SourceAssistant Source = "assistant"
	SourceTool      Source = "tool"
	SourceResponse  Source = "response"
)

// Segment is one unit of text to inspect, e.g. one chat message.
type Segment struct {
	Index  int    // position in the request (message index)
	Source Source // who produced it
	Text   string
}

type Finding struct {
	Kind     Kind     `json:"kind"`
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Score    float64  `json:"score"`
	Segment  int      `json:"segment"`
	Source   Source   `json:"source"`
	Start    int      `json:"start"`
	End      int      `json:"end"`
	Preview  string   `json:"preview,omitempty"`
}

func (s *Severity) UnmarshalText(b []byte) error {
	switch string(b) {
	case "low":
		*s = SevLow
	case "medium":
		*s = SevMedium
	case "high":
		*s = SevHigh
	case "critical":
		*s = SevCritical
	default:
		*s = 0
	}
	return nil
}
