// Package policy holds per-tenant security policy and the authorization
// decisions derived from it. Every decision function is default-deny: an
// empty or partially specified policy grants nothing.
package policy

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

type Action string

const (
	ActionAllow  Action = "allow"
	ActionLog    Action = "log"
	ActionRedact Action = "redact"
	ActionBlock  Action = "block"
)

// Severity ordering used when merging decisions: the strictest wins.
func (a Action) rank() int {
	switch a {
	case ActionBlock:
		return 3
	case ActionRedact:
		return 2
	case ActionLog:
		return 1
	default:
		return 0
	}
}

// Stricter returns whichever of a and b is more restrictive.
func Stricter(a, b Action) Action {
	if b.rank() > a.rank() {
		return b
	}
	return a
}

type Policy struct {
	// Injection/jailbreak handling for prompts and tool output.
	Injection InjectionPolicy `yaml:"injection" json:"injection"`
	// Secret and PII handling, applied to both directions.
	Secrets SecretPolicy `yaml:"secrets" json:"secrets"`
	// Models this tenant may call. Glob patterns; empty means none.
	Models []string `yaml:"models" json:"models"`
	// Tool rules for the MCP proxy, evaluated in order; first match wins.
	Tools []ToolRule `yaml:"tools" json:"tools"`
	// RateLimit applies per tenant across all gateway replicas.
	RateLimit RateLimit `yaml:"rate_limit" json:"rate_limit"`
	// DetectorFailure decides what happens when the ML detector is
	// unreachable or times out: "block" (default) or "heuristics".
	DetectorFailure string `yaml:"detector_failure" json:"detector_failure"`
	// InspectResponses enables streaming inspection of model output.
	InspectResponses *bool `yaml:"inspect_responses" json:"inspect_responses"`
	MaxPromptChars   int   `yaml:"max_prompt_chars" json:"max_prompt_chars"`
}

type InjectionPolicy struct {
	// Threshold overrides the detector's calibrated threshold when > 0.
	Threshold float64 `yaml:"threshold" json:"threshold"`
	Action    Action  `yaml:"action" json:"action"`
	// ToolOutputAction applies to text that arrived from tools or retrieved
	// documents (indirect injection). Defaults to Action.
	ToolOutputAction Action `yaml:"tool_output_action" json:"tool_output_action"`
}

type SecretPolicy struct {
	Action Action `yaml:"action" json:"action"`
	// PIIAction applies to emails, phone numbers, card numbers, SSNs.
	PIIAction Action `yaml:"pii_action" json:"pii_action"`
	// Ignore lists rule IDs that this tenant does not want flagged.
	Ignore []string `yaml:"ignore" json:"ignore"`
}

type RateLimit struct {
	RPS   float64 `yaml:"rps" json:"rps"`
	Burst int     `yaml:"burst" json:"burst"`
}

type ToolRule struct {
	Server string `yaml:"server" json:"server"`
	// Tool is a glob such as "read_*" or "*".
	Tool  string   `yaml:"tool" json:"tool"`
	Allow bool     `yaml:"allow" json:"allow"`
	Roles []string `yaml:"roles" json:"roles"`
	// Args constrains string arguments by regular expression. The whole
	// value must match; a missing argument with a constraint is denied.
	Args map[string]string `yaml:"args" json:"args"`
	// Paths names arguments that are filesystem paths. They must be relative
	// and already in clean form (path.Clean(v) == v, no leading ".."), which
	// a regex alone cannot express in RE2 (no lookahead).
	Paths []string `yaml:"paths" json:"paths"`

	compiled map[string]*regexp.Regexp
}

func (p *Policy) ApplyDefaults() {
	if p.Injection.Action == "" {
		p.Injection.Action = ActionBlock
	}
	if p.Injection.ToolOutputAction == "" {
		p.Injection.ToolOutputAction = p.Injection.Action
	}
	if p.Secrets.Action == "" {
		p.Secrets.Action = ActionRedact
	}
	if p.Secrets.PIIAction == "" {
		p.Secrets.PIIAction = ActionLog
	}
	if p.DetectorFailure == "" {
		p.DetectorFailure = "block"
	}
	if p.InspectResponses == nil {
		t := true
		p.InspectResponses = &t
	}
	if p.MaxPromptChars == 0 {
		p.MaxPromptChars = 200_000
	}
}

func (p *Policy) InspectsResponses() bool { return p.InspectResponses == nil || *p.InspectResponses }

func (p *Policy) Validate(mcpServers map[string]bool) error {
	var errs []error
	for _, a := range []Action{p.Injection.Action, p.Injection.ToolOutputAction} {
		if a != ActionBlock && a != ActionLog {
			errs = append(errs, fmt.Errorf("injection action %q must be block or log", a))
		}
	}
	for _, a := range []Action{p.Secrets.Action, p.Secrets.PIIAction} {
		if a != ActionBlock && a != ActionRedact && a != ActionLog {
			errs = append(errs, fmt.Errorf("secret action %q must be block, redact or log", a))
		}
	}
	if p.DetectorFailure != "block" && p.DetectorFailure != "heuristics" {
		errs = append(errs, fmt.Errorf("detector_failure must be block or heuristics"))
	}
	if p.Injection.Threshold < 0 || p.Injection.Threshold >= 1 {
		errs = append(errs, fmt.Errorf("injection threshold must be in [0,1)"))
	}
	if p.RateLimit.RPS < 0 || p.RateLimit.Burst < 0 {
		errs = append(errs, fmt.Errorf("rate limit must be non-negative"))
	}
	for _, m := range p.Models {
		if _, err := path.Match(m, ""); err != nil {
			errs = append(errs, fmt.Errorf("model pattern %q: %w", m, err))
		}
	}
	for i := range p.Tools {
		r := &p.Tools[i]
		if r.Server != "*" && !mcpServers[r.Server] {
			errs = append(errs, fmt.Errorf("tool rule %d: unknown mcp server %q", i, r.Server))
		}
		if _, err := path.Match(r.Tool, ""); err != nil || r.Tool == "" {
			errs = append(errs, fmt.Errorf("tool rule %d: bad tool pattern %q", i, r.Tool))
		}
		if err := r.compile(); err != nil {
			errs = append(errs, fmt.Errorf("tool rule %d: %w", i, err))
		}
	}
	return errors.Join(errs...)
}

func (r *ToolRule) compile() error {
	r.compiled = make(map[string]*regexp.Regexp, len(r.Args))
	for k, expr := range r.Args {
		re, err := regexp.Compile(`^(?:` + expr + `)$`)
		if err != nil {
			return fmt.Errorf("arg %q: %w", k, err)
		}
		r.compiled[k] = re
	}
	return nil
}

// ModelAllowed reports whether the tenant may call model.
func (p *Policy) ModelAllowed(model string) bool {
	for _, m := range p.Models {
		if ok, _ := path.Match(m, model); ok {
			return true
		}
	}
	return false
}

type ToolDecision struct {
	Allowed bool
	Reason  string
	Rule    int // index of the matching rule, -1 if none
}

// AuthorizeTool evaluates rules in order. The first rule whose server and
// tool pattern match decides; if it allows, role and argument constraints
// must also hold. No match means deny.
func (p *Policy) AuthorizeTool(server, tool, role string, args map[string]any) ToolDecision {
	for i := range p.Tools {
		r := &p.Tools[i]
		if r.Server != "*" && r.Server != server {
			continue
		}
		if ok, _ := path.Match(r.Tool, tool); !ok {
			continue
		}
		if !r.Allow {
			return ToolDecision{false, "denied by rule", i}
		}
		if len(r.Roles) > 0 && !slices.Contains(r.Roles, role) {
			return ToolDecision{false, fmt.Sprintf("role %q not permitted", role), i}
		}
		if r.compiled == nil && len(r.Args) > 0 {
			// Validate was never run; refuse rather than compile lazily,
			// which would race between concurrent requests.
			return ToolDecision{false, "policy not validated", i}
		}
		for _, name := range r.Paths {
			s, ok := args[name].(string)
			if !ok {
				return ToolDecision{false, fmt.Sprintf("path argument %q required by policy", name), i}
			}
			if !safeRelPath(s) {
				return ToolDecision{false, fmt.Sprintf("argument %q is not a safe relative path", name), i}
			}
		}
		for name, re := range r.compiled {
			v, ok := args[name]
			if !ok {
				return ToolDecision{false, fmt.Sprintf("argument %q required by policy", name), i}
			}
			s, ok := v.(string)
			if !ok || !re.MatchString(s) {
				return ToolDecision{false, fmt.Sprintf("argument %q violates constraint", name), i}
			}
		}
		return ToolDecision{true, "allowed by rule", i}
	}
	return ToolDecision{false, "no matching rule (default deny)", -1}
}

func safeRelPath(p string) bool {
	if p == "" || strings.ContainsRune(p, 0) || strings.ContainsRune(p, '\\') || path.IsAbs(p) {
		return false
	}
	c := path.Clean(p)
	return c == p && c != ".." && !strings.HasPrefix(c, "../")
}
