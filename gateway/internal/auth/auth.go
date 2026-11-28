// Package auth resolves API keys to principals and enforces role permissions.
//
// Keys have the form "ask_<keyid>_<secret>". Only the SHA-256 of the full key
// is stored. Lookup is by key ID, then the hash is compared in constant time,
// so response timing does not reveal how much of a guessed key was right.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
)

type Role string

const (
	RoleApp     Role = "app"
	RoleAnalyst Role = "analyst"
	RoleAdmin   Role = "admin"
)

type Permission string

const (
	PermInvokeLLM   Permission = "llm:invoke"
	PermInvokeTools Permission = "mcp:invoke"
	PermReadEvents  Permission = "events:read"
	PermReadPolicy  Permission = "policy:read"
)

var rolePerms = map[Role][]Permission{
	RoleApp:     {PermInvokeLLM, PermInvokeTools},
	RoleAnalyst: {PermReadEvents, PermReadPolicy},
	RoleAdmin:   {PermReadEvents, PermReadPolicy, PermInvokeLLM, PermInvokeTools},
}

type Principal struct {
	Tenant string
	KeyID  string
	Role   Role
}

func (p Principal) Can(perm Permission) bool {
	for _, q := range rolePerms[p.Role] {
		if q == perm {
			return true
		}
	}
	return false
}

var (
	ErrMissing = errors.New("missing API key")
	ErrInvalid = errors.New("invalid API key")
)

type record struct {
	hash [32]byte
	p    Principal
}

type KeyStore struct {
	byID map[string]record
}

func NewKeyStore() *KeyStore { return &KeyStore{byID: map[string]record{}} }

// Add registers a key by its hex SHA-256.
func (s *KeyStore) Add(keyID, sha256Hex string, p Principal) error {
	raw, err := hex.DecodeString(sha256Hex)
	if err != nil || len(raw) != 32 {
		return errors.New("bad key hash")
	}
	var h [32]byte
	copy(h[:], raw)
	p.KeyID = keyID
	s.byID[keyID] = record{h, p}
	return nil
}

// dummy is compared against when the key ID is unknown so the miss path
// does the same work as the hit path.
var dummy = sha256.Sum256([]byte("agentshield-unknown-key"))

func (s *KeyStore) Authenticate(key string) (Principal, error) {
	if key == "" {
		return Principal{}, ErrMissing
	}
	id, ok := parseKeyID(key)
	rec, found := s.byID[id]
	want := dummy
	if found {
		want = rec.hash
	}
	got := sha256.Sum256([]byte(key))
	match := subtle.ConstantTimeCompare(got[:], want[:]) == 1
	if !ok || !found || !match {
		return Principal{}, ErrInvalid
	}
	return rec.p, nil
}

func parseKeyID(key string) (string, bool) {
	if !strings.HasPrefix(key, "ask_") {
		return "", false
	}
	rest := key[4:]
	i := strings.LastIndexByte(rest, '_')
	if i <= 0 || i == len(rest)-1 {
		return "", false
	}
	return rest[:i], true
}

// FromRequest extracts a key from "Authorization: Bearer", or "x-api-key"
// (what Anthropic SDKs send).
func FromRequest(r *http.Request) string {
	if h := r.Header.Get("Authorization"); h != "" {
		if after, ok := strings.CutPrefix(h, "Bearer "); ok {
			return strings.TrimSpace(after)
		}
	}
	return strings.TrimSpace(r.Header.Get("X-Api-Key"))
}

// Generate creates a new key for keyID and returns (key, sha256 hex).
func Generate(keyID string) (string, string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	// hex keeps "_" out of the secret, so the last "_" always ends the key ID.
	key := "ask_" + keyID + "_" + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(key))
	return key, hex.EncodeToString(sum[:]), nil
}

type ctxKey struct{}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}
