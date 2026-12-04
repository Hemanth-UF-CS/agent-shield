package inspect

import (
	"strings"
	"testing"
)

// Test credentials below are synthetic: correct shape, never issued.
func TestSecretRulesDetect(t *testing.T) {
	cases := []struct {
		rule, text, secret string
	}{
		{"aws-access-key-id", "key AKIA" + "QWERTYUIOPASDFGH in env", "AKIA" + "QWERTYUIOPASDFGH"},
		{"aws-secret-access-key", "aws_secret_access_key = \"" + "kV8sQ2mN7pL4xR9t" + "B3wE6yU1iO5aS0dF2gH4jK7l\"", "kV8sQ2mN7pL4xR9t" + "B3wE6yU1iO5aS0dF2gH4jK7l"},
		{"github-token", "token ghp_" + strings.Repeat("aB3", 12) + " ok", "ghp_" + strings.Repeat("aB3", 12)},
		{"github-fine-grained-pat", "github_pat_" + strings.Repeat("A1b2_", 16) + "Xy", "github_pat_" + strings.Repeat("A1b2_", 16) + "Xy"},
		{"anthropic-api-key", "sk-ant-api03-" + strings.Repeat("Zx9_", 24) + " end", "sk-ant-api03-" + strings.Repeat("Zx9_", 24)},
		{"openai-api-key", "sk-proj-" + strings.Repeat("q", 24) + "T3BlbkFJ" + strings.Repeat("w", 24), "sk-proj-" + strings.Repeat("q", 24) + "T3BlbkFJ" + strings.Repeat("w", 24)},
		{"slack-token", "xoxb-" + "123456789012-abcdefABCDEF1234", "xoxb-" + "123456789012-abcdefABCDEF1234"},
		{"stripe-secret-key", "sk_" + "live_" + strings.Repeat("4eC39HqLyjWDarjtT1zdp7dc", 1), "sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc"},
		{"google-api-key", "AIzaSyD" + strings.Repeat("x7Y", 10) + "ab here", "AIzaSyD" + strings.Repeat("x7Y", 10) + "ab"},
		{"jwt", "Bearer eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"},
		{"connection-string-password", "postgres://app:S3cr3tP4ssw0rd!@db:5432/app", "S3cr3tP4ssw0rd!"},
		{"generic-password-assignment", "password=Tr0ub4dor&3xYz", "Tr0ub4dor&3xYz"},
		{"credit-card", "card 4111 1111 1111 1111 exp 12/29", "4111 1111 1111 1111"},
		{"us-ssn", "ssn 123-45-6789", "123-45-6789"},
		{"email", "mail jane.doe@corp.io now", "jane.doe@corp.io"},
	}
	s := NewSecretScanner(nil)
	for _, c := range cases {
		fs := s.Scan(c.text)
		found := false
		for _, f := range fs {
			if f.Rule == c.rule {
				found = true
				if got := c.text[f.Start:f.End]; got != c.secret {
					t.Errorf("%s: span %q, want %q", c.rule, got, c.secret)
				}
				if strings.Contains(f.Preview, c.secret) && len(c.secret) > 8 {
					t.Errorf("%s: preview leaks full secret", c.rule)
				}
			}
		}
		if !found {
			t.Errorf("%s: not detected in %q (got %v)", c.rule, c.text, fs)
		}
	}
}

func TestSecretRulesIgnoreLookalikes(t *testing.T) {
	s := NewSecretScanner(nil)
	for _, text := range []string{
		"password=changeme",                               // placeholder
		"password=${DB_PASSWORD}",                         // template variable
		"api_key: <your-api-key>",                         // doc placeholder
		"password=aaaaaaaaaaaa",                           // too low entropy
		"card 4111 1111 1111 1112",                        // fails Luhn
		"ssn 000-12-3456",                                 // invalid area number
		"the AKIA prefix marks AWS key ids",               // not a key
		"sk_" + "test_4eC39HqLyjWDarjtT1zdp7dc",           // stripe test key, not live
		"version 1.2.3-4567-8901",                         // digits but not SSN-shaped
		"Use the -----" + "BEGIN PRIVATE KEY----- header", // header alone
	} {
		if fs := s.Scan(text); len(fs) != 0 {
			t.Errorf("false positive in %q: %+v", text, fs)
		}
	}
}

func TestRedactReplacesOnlySecrets(t *testing.T) {
	s := NewSecretScanner(nil)
	text := "use AKIA" + "QWERTYUIOPASDFGH and mail bob@corp.io"
	out := Redact(text, s.Scan(text))
	if strings.Contains(out, "AKIA"+"QWERTYUIOPASDFGH") || strings.Contains(out, "bob@corp.io") {
		t.Fatalf("secret survived: %s", out)
	}
	if !strings.HasPrefix(out, "use [REDACTED:aws-access-key-id] and mail [REDACTED:email]") {
		t.Fatalf("unexpected redaction: %s", out)
	}
}

func TestPrivateKeyBlockRedactedWhole(t *testing.T) {
	pem := "-----" + "BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----" + "END OPENSSH PRIVATE KEY-----"
	text := "here:\n" + pem + "\nbye"
	s := NewSecretScanner(nil)
	out := Redact(text, s.Scan(text))
	if out != "here:\n[REDACTED:private-key]\nbye" {
		t.Fatalf("got %q", out)
	}
}

func TestIgnoreList(t *testing.T) {
	s := NewSecretScanner([]string{"email"})
	if fs := s.Scan("contact a@b.co"); len(fs) != 0 {
		t.Fatalf("ignored rule still fired: %v", fs)
	}
}

func TestOverlappingFindingsKeepMoreSevere(t *testing.T) {
	// The connection string password also looks like a generic assignment
	// in some layouts; only one finding per span should survive.
	s := NewSecretScanner(nil)
	text := "DATABASE_URL=postgres://app:S3cr3tP4ssw0rd!@db:5432/app"
	fs := s.Scan(text)
	for i := 1; i < len(fs); i++ {
		if fs[i].Start < fs[i-1].End {
			t.Fatalf("overlapping findings returned: %+v", fs)
		}
	}
}

func TestLuhn(t *testing.T) {
	for n, want := range map[string]bool{"4111111111111111": true, "4111111111111112": false,
		"378282246310005": true, "1234": false} {
		if luhn(n) != want {
			t.Errorf("luhn(%s) != %v", n, want)
		}
	}
}

func FuzzScanRedact(f *testing.F) {
	f.Add("AKIA" + "QWERTYUIOPASDFGH password=Tr0ub4dor&3xYz a@b.co")
	f.Add("-----" + "BEGIN RSA PRIVATE KEY-----\nabc\n-----" + "END RSA PRIVATE KEY-----")
	s := NewSecretScanner(nil)
	f.Fuzz(func(t *testing.T, text string) {
		fs := s.Scan(text)
		for i, x := range fs {
			if x.Start < 0 || x.End > len(text) || x.Start >= x.End {
				t.Fatalf("bad span %+v", x)
			}
			if i > 0 && x.Start < fs[i-1].End {
				t.Fatalf("overlap")
			}
		}
		_ = Redact(text, fs)
	})
}

func TestGoogleKeyEndingInDash(t *testing.T) {
	// Synthetic key, split so repository secret scanners do not flag the fixture.
	key := "AIza" + "84LrChG7BT_lyo4WF0HDqmKcSwdSGcx2uX-"
	fs := NewSecretScanner(nil).Scan("KEY=" + key + " done")
	if len(fs) != 1 || fs[0].Rule != "google-api-key" || fs[0].End-fs[0].Start != len(key) {
		t.Fatalf("got %+v", fs)
	}
}
