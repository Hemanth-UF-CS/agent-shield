package config

import (
	"strings"
	"testing"
)

const hash = "0000000000000000000000000000000000000000000000000000000000000001"

const valid = `
listen: ":8080"
detector: {url: "http://detector:8000", timeout: 120ms}
upstreams:
  - {name: openai, url: "https://api.openai.com", api_key_env: OPENAI_KEY}
  - {name: claude, url: "https://api.anthropic.com", dialect: anthropic, api_key_env: ANTHROPIC_KEY}
mcp_servers:
  - {name: repo, url: "http://repo-mcp:8002/mcp"}
tenants:
  - id: acme
    upstreams: {openai: openai, anthropic: claude}
    keys: [{id: acme-app, sha256: "` + hash + `", role: app}]
    policy:
      models: ["gpt-4o*"]
      tools:
        - {server: repo, tool: "read_*", allow: true, args: {path: "src/.*"}}
`

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestParseValid(t *testing.T) {
	c, err := Parse([]byte(valid), env(map[string]string{"OPENAI_KEY": "sk-1", "ANTHROPIC_KEY": "sk-2"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Upstreams[0].APIKey != "sk-1" || c.Upstreams[1].APIKey != "sk-2" {
		t.Fatal("api keys not resolved from env")
	}
	if c.Upstreams[0].Dialect != "openai" {
		t.Fatal("dialect default not applied")
	}
	if c.Detector.Timeout.Milliseconds() != 120 {
		t.Fatalf("timeout %v", c.Detector.Timeout)
	}
	p := c.Tenants[0].Policy
	if p.Injection.Action != "block" || p.Secrets.Action != "redact" {
		t.Fatal("policy defaults not applied")
	}
	// the arg constraint must be compiled on the stored policy, not a copy
	if !p.AuthorizeTool("repo", "read_file", "app", map[string]any{"path": "src/a.go"}).Allowed {
		t.Fatal("validated rule should allow matching args")
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":     strings.Replace(valid, "listen:", "listn:", 1),
		"bad url":           strings.Replace(valid, "https://api.openai.com", "ftp://x", 1),
		"unknown upstream":  strings.Replace(valid, "{openai: openai,", "{openai: nope,", 1),
		"dialect mismatch":  strings.Replace(valid, "anthropic: claude}", "anthropic: openai}", 1),
		"bad hash":          strings.Replace(valid, hash, "abc", 1),
		"bad role":          strings.Replace(valid, "role: app", "role: root", 1),
		"unknown mcp":       strings.Replace(valid, "server: repo", "server: other", 1),
		"bad tenant id":     strings.Replace(valid, "id: acme\n", "id: ACME!\n", 1),
		"bad policy action": strings.Replace(valid, `models: ["gpt-4o*"]`, "injection: {action: maybe}", 1),
	}
	for name, y := range cases {
		if _, err := Parse([]byte(y), env(nil)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestDuplicateKeyIDsRejected(t *testing.T) {
	y := strings.Replace(valid, `keys: [{id: acme-app, sha256: "`+hash+`", role: app}]`,
		`keys: [{id: k, sha256: "`+hash+`", role: app}, {id: k, sha256: "`+hash+`", role: admin}]`, 1)
	if _, err := Parse([]byte(y), env(nil)); err == nil {
		t.Fatal("duplicate key ids must be rejected")
	}
}
