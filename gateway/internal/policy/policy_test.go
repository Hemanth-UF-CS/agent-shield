package policy

import "testing"

func validated(t *testing.T, p Policy) *Policy {
	t.Helper()
	p.ApplyDefaults()
	if err := p.Validate(map[string]bool{"repo": true, "docs": true}); err != nil {
		t.Fatalf("validate: %v", err)
	}
	return &p
}

func TestDefaultsAreStrict(t *testing.T) {
	var p Policy
	p.ApplyDefaults()
	if p.Injection.Action != ActionBlock || p.Injection.ToolOutputAction != ActionBlock {
		t.Fatalf("injection defaults should block, got %+v", p.Injection)
	}
	if p.DetectorFailure != "block" {
		t.Fatalf("detector failure should default to block, got %q", p.DetectorFailure)
	}
	if !p.InspectsResponses() {
		t.Fatal("responses should be inspected by default")
	}
}

func TestEmptyPolicyAuthorizesNothing(t *testing.T) {
	p := validated(t, Policy{})
	if p.ModelAllowed("gpt-4o") {
		t.Fatal("no model rules should allow no models")
	}
	if d := p.AuthorizeTool("repo", "read_file", "app", nil); d.Allowed || d.Rule != -1 {
		t.Fatalf("no tool rules should deny, got %+v", d)
	}
}

func TestModelGlobs(t *testing.T) {
	p := validated(t, Policy{Models: []string{"gpt-4o*", "claude-*"}})
	for model, want := range map[string]bool{
		"gpt-4o": true, "gpt-4o-mini": true, "claude-sonnet-4": true, "gpt-3.5-turbo": false, "": false,
	} {
		if got := p.ModelAllowed(model); got != want {
			t.Errorf("ModelAllowed(%q) = %v, want %v", model, got, want)
		}
	}
}

func TestFirstMatchingToolRuleWins(t *testing.T) {
	p := validated(t, Policy{Tools: []ToolRule{
		{Server: "repo", Tool: "delete_*", Allow: false},
		{Server: "repo", Tool: "*", Allow: true},
	}})
	if d := p.AuthorizeTool("repo", "delete_repository", "app", nil); d.Allowed || d.Rule != 0 {
		t.Fatalf("delete should hit deny rule 0, got %+v", d)
	}
	if d := p.AuthorizeTool("repo", "read_file", "app", nil); !d.Allowed || d.Rule != 1 {
		t.Fatalf("read should hit allow rule 1, got %+v", d)
	}
	if d := p.AuthorizeTool("docs", "read_file", "app", nil); d.Allowed {
		t.Fatal("rules for repo must not apply to docs")
	}
}

func TestRoleRestriction(t *testing.T) {
	p := validated(t, Policy{Tools: []ToolRule{{Server: "*", Tool: "send_email", Allow: true, Roles: []string{"admin"}}}})
	if p.AuthorizeTool("docs", "send_email", "app", nil).Allowed {
		t.Fatal("app role should be denied")
	}
	if !p.AuthorizeTool("docs", "send_email", "admin", nil).Allowed {
		t.Fatal("admin role should be allowed")
	}
}

func TestArgumentConstraints(t *testing.T) {
	p := validated(t, Policy{Tools: []ToolRule{{Server: "repo", Tool: "read_file", Allow: true,
		Args: map[string]string{"path": `src/[A-Za-z0-9_/.-]+`}}}})
	cases := []struct {
		args map[string]any
		ok   bool
	}{
		{map[string]any{"path": "src/main.go"}, true},
		{map[string]any{"path": "../../etc/passwd"}, false},
		{map[string]any{"path": "src/main.go\n../.env"}, false}, // anchored: whole value must match
		{map[string]any{"path": "/home/user/.ssh/id_rsa"}, false},
		{map[string]any{"path": 42}, false},
		{map[string]any{}, false},
	}
	for _, c := range cases {
		if got := p.AuthorizeTool("repo", "read_file", "app", c.args).Allowed; got != c.ok {
			t.Errorf("args %v: allowed=%v want %v", c.args, got, c.ok)
		}
	}
}

func TestUnvalidatedRuleWithArgsDenies(t *testing.T) {
	p := &Policy{Tools: []ToolRule{{Server: "repo", Tool: "read_file", Allow: true, Args: map[string]string{"path": ".*"}}}}
	if p.AuthorizeTool("repo", "read_file", "app", map[string]any{"path": "x"}).Allowed {
		t.Fatal("rule with uncompiled constraints must deny")
	}
}

func TestValidateRejectsBadPolicies(t *testing.T) {
	servers := map[string]bool{"repo": true}
	bad := []Policy{
		{Injection: InjectionPolicy{Action: "redact"}},
		{Secrets: SecretPolicy{Action: "allow"}},
		{DetectorFailure: "allow"},
		{Injection: InjectionPolicy{Threshold: 1.5}},
		{Tools: []ToolRule{{Server: "nope", Tool: "*", Allow: true}}},
		{Tools: []ToolRule{{Server: "repo", Tool: "[", Allow: true}}},
		{Tools: []ToolRule{{Server: "repo", Tool: "x", Allow: true, Args: map[string]string{"a": "("}}}},
		{RateLimit: RateLimit{RPS: -1}},
		{Models: []string{"["}},
	}
	for i, p := range bad {
		p.ApplyDefaults()
		if err := p.Validate(servers); err == nil {
			t.Errorf("case %d: expected validation error for %+v", i, p)
		}
	}
}

func TestStricter(t *testing.T) {
	if Stricter(ActionLog, ActionBlock) != ActionBlock || Stricter(ActionRedact, ActionLog) != ActionRedact ||
		Stricter(ActionAllow, ActionAllow) != ActionAllow {
		t.Fatal("Stricter ordering wrong")
	}
}

func TestPathArgumentsRejectTraversal(t *testing.T) {
	p := validated(t, Policy{Tools: []ToolRule{{Server: "repo", Tool: "read_file", Allow: true, Paths: []string{"path"},
		Args: map[string]string{"path": `src/.*`}}}})
	for v, ok := range map[string]bool{
		"src/main.go": true, "src/a/b.txt": true,
		"src/../../etc/passwd": false, "src/./main.go": false, "src//main.go": false,
		"/src/main.go": false, "src/main.go\x00": false, "src\\..\\x": false,
	} {
		if got := p.AuthorizeTool("repo", "read_file", "app", map[string]any{"path": v}).Allowed; got != ok {
			t.Errorf("%q: allowed=%v want %v", v, got, ok)
		}
	}
}
