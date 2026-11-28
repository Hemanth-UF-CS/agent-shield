package auth

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func store(t *testing.T) (*KeyStore, string) {
	t.Helper()
	key, hash, err := Generate("acme-app")
	if err != nil {
		t.Fatal(err)
	}
	s := NewKeyStore()
	if err := s.Add("acme-app", hash, Principal{Tenant: "acme", Role: RoleApp}); err != nil {
		t.Fatal(err)
	}
	return s, key
}

func TestAuthenticateValidKey(t *testing.T) {
	s, key := store(t)
	p, err := s.Authenticate(key)
	if err != nil {
		t.Fatal(err)
	}
	if p.Tenant != "acme" || p.KeyID != "acme-app" || p.Role != RoleApp {
		t.Fatalf("unexpected principal %+v", p)
	}
}

func TestAuthenticateRejects(t *testing.T) {
	s, key := store(t)
	for name, k := range map[string]string{
		"empty":          "",
		"wrong secret":   key[:len(key)-2] + "00",
		"unknown id":     strings.Replace(key, "acme-app", "other-app", 1),
		"no prefix":      strings.TrimPrefix(key, "ask_"),
		"truncated":      "ask_acme-app_",
		"only id":        "ask_acme-app",
		"garbage":        "Bearer nonsense",
		"appended bytes": key + "x",
	} {
		if _, err := s.Authenticate(k); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestKeyIDMayContainUnderscore(t *testing.T) {
	key, hash, _ := Generate("team_a_ci")
	s := NewKeyStore()
	_ = s.Add("team_a_ci", hash, Principal{Tenant: "a", Role: RoleApp})
	if _, err := s.Authenticate(key); err != nil {
		t.Fatalf("underscore in key id broke parsing: %v", err)
	}
}

func TestRolePermissions(t *testing.T) {
	app := Principal{Role: RoleApp}
	analyst := Principal{Role: RoleAnalyst}
	admin := Principal{Role: RoleAdmin}
	if !app.Can(PermInvokeLLM) || app.Can(PermReadEvents) {
		t.Fatal("app should invoke but not read events")
	}
	if analyst.Can(PermInvokeLLM) || analyst.Can(PermInvokeTools) || !analyst.Can(PermReadEvents) {
		t.Fatal("analyst should only read")
	}
	if !admin.Can(PermReadEvents) || !admin.Can(PermInvokeLLM) {
		t.Fatal("admin should do both")
	}
	if (Principal{Role: "superuser"}).Can(PermReadEvents) {
		t.Fatal("unknown roles must have no permissions")
	}
}

func TestFromRequest(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer ask_x_y")
	if FromRequest(r) != "ask_x_y" {
		t.Fatal("bearer not parsed")
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Api-Key", " ask_x_z ")
	if FromRequest(r) != "ask_x_z" {
		t.Fatal("x-api-key not parsed")
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Basic abc")
	if FromRequest(r) != "" {
		t.Fatal("basic auth must not be accepted as a key")
	}
}

func TestGeneratedKeysAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		k, _, _ := Generate("k")
		if seen[k] {
			t.Fatal("duplicate key generated")
		}
		seen[k] = true
	}
}
