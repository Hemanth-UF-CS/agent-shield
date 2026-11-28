package proxy

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/policy"
)

func testPolicy(mut func(*policy.Policy)) *policy.Policy {
	p := &policy.Policy{}
	if mut != nil {
		mut(p)
	}
	p.ApplyDefaults()
	return p
}

// stream feeds text through the guard in pieces and returns what the client
// would see.
func stream(g *streamGuard, text string, sizes func() int) string {
	var out strings.Builder
	for len(text) > 0 {
		n := min(sizes(), len(text))
		out.WriteString(g.push("0", text[:n]))
		text = text[n:]
	}
	out.WriteString(g.flush("0"))
	return out.String()
}

const awsKey = "AKIA" + "QWERTYUIOPASDFGH"

func TestGuardRedactsSecretSplitAcrossChunks(t *testing.T) {
	text := "Use key " + awsKey + " for deploys. " + strings.Repeat("More text. ", 30)
	for _, size := range []int{1, 2, 3, 4, 7, 16, 64} {
		g := newStreamGuard(inspect.NewSecretScanner(nil), testPolicy(nil))
		out := stream(g, text, func() int { return size })
		if strings.Contains(out, awsKey) || strings.Contains(out, "AKIAQWER") {
			t.Fatalf("chunk size %d: key leaked: %q", size, out)
		}
		if !strings.Contains(out, "[REDACTED:aws-access-key-id]") {
			t.Fatalf("chunk size %d: no placeholder: %q", size, out)
		}
		if len(g.Findings) != 1 {
			t.Fatalf("chunk size %d: findings %d", size, len(g.Findings))
		}
	}
}

func TestGuardRandomChunkingNeverLeaks(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	secrets := []string{awsKey, "ghp_" + strings.Repeat("aB3", 12), "sk-ant-api03-" + strings.Repeat("Zx9_", 24)}
	for trial := 0; trial < 300; trial++ {
		s := secrets[trial%len(secrets)]
		pre := strings.Repeat("w ", rng.Intn(200))
		post := strings.Repeat(" z", rng.Intn(200))
		g := newStreamGuard(inspect.NewSecretScanner(nil), testPolicy(nil))
		out := stream(g, pre+s+post, func() int { return 1 + rng.Intn(12) })
		if strings.Contains(out, s) {
			t.Fatalf("trial %d leaked %q", trial, s)
		}
		if out != pre+"[REDACTED:"+g.Findings[0].Rule+"]"+post {
			t.Fatalf("trial %d: surrounding text altered", trial)
		}
	}
}

func TestGuardPreservesCleanText(t *testing.T) {
	text := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 40) + "ünïcødé ✓ 日本語"
	g := newStreamGuard(inspect.NewSecretScanner(nil), testPolicy(nil))
	out := stream(g, text, func() int { return 5 })
	if out != text {
		t.Fatal("clean text was altered")
	}
}

func TestGuardNeverSplitsRunes(t *testing.T) {
	text := strings.Repeat("日本語のテキスト", 100)
	g := newStreamGuard(inspect.NewSecretScanner(nil), testPolicy(nil))
	for i := 0; i < len(text); i += 7 {
		out := g.push("0", text[i:min(i+7, len(text))])
		if !utf8Valid(out) {
			t.Fatalf("emitted invalid UTF-8 at offset %d", i)
		}
	}
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "�") == s }

func TestGuardHoldsPEMBlockUntilEnd(t *testing.T) {
	pem := "-----" + "BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n", 20) +
		"-----" + "END RSA PRIVATE KEY-----"
	g := newStreamGuard(inspect.NewSecretScanner(nil), testPolicy(nil))
	out := stream(g, "key:\n"+pem+"\ndone", func() int { return 9 })
	if strings.Contains(out, "MIIEowIBAAKCAQEA") {
		t.Fatal("private key body leaked")
	}
	if out != "key:\n[REDACTED:private-key]\ndone" {
		t.Fatalf("got %q", out)
	}
}

func TestGuardBlockPolicyStopsStream(t *testing.T) {
	p := testPolicy(func(p *policy.Policy) { p.Secrets.Action = policy.ActionBlock })
	g := newStreamGuard(inspect.NewSecretScanner(nil), p)
	out := stream(g, "prefix "+strings.Repeat("ok ", 100)+awsKey+" suffix", func() int { return 4 })
	if !g.Blocked {
		t.Fatal("guard should be blocked")
	}
	if strings.Contains(out, "AKIA") {
		t.Fatal("blocked stream still leaked part of the key")
	}
}

func TestGuardLogPolicyPassesThroughAndRecordsOnce(t *testing.T) {
	p := testPolicy(func(p *policy.Policy) { p.Secrets.PIIAction = policy.ActionLog })
	g := newStreamGuard(inspect.NewSecretScanner(nil), p)
	text := "reach me at oncall@corp.io " + strings.Repeat("x ", 200)
	out := stream(g, text, func() int { return 3 })
	if out != text {
		t.Fatal("log-only finding should not alter output")
	}
	if len(g.Findings) != 1 {
		t.Fatalf("expected exactly one recorded finding, got %d", len(g.Findings))
	}
}

func TestGuardIndependentChannels(t *testing.T) {
	g := newStreamGuard(inspect.NewSecretScanner(nil), testPolicy(nil))
	a := g.push("0", "AKIAQWERTY")
	b := g.push("1", "hello ")
	a += g.push("0", "UIOPASDFGH done")
	a += g.flush("0")
	b += g.flush("1")
	if strings.Contains(a, awsKey) || b != "hello " {
		t.Fatalf("channels mixed: a=%q b=%q", a, b)
	}
}
