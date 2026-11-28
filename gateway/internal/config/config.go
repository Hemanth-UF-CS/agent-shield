// Package config loads and validates the gateway configuration.
//
// Tenants, API key hashes, upstreams and policies live in one YAML file so a
// deployment can be reviewed as a single diff. Secrets (upstream API keys,
// database passwords) are never stored in the file: they are referenced by
// environment variable name and resolved at load time.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/policy"
)

type Config struct {
	Listen       string           `yaml:"listen"`
	AdminListen  string           `yaml:"admin_listen"`
	DashboardDir string           `yaml:"dashboard_dir"`
	Detector     DetectorConfig   `yaml:"detector"`
	Redis        RedisConfig      `yaml:"redis"`
	Postgres     PostgresConfig   `yaml:"postgres"`
	Upstreams    []UpstreamConfig `yaml:"upstreams"`
	MCPServers   []MCPServer      `yaml:"mcp_servers"`
	Tenants      []TenantConfig   `yaml:"tenants"`
	Limits       Limits           `yaml:"limits"`
}

type DetectorConfig struct {
	URL     string        `yaml:"url"`
	Timeout time.Duration `yaml:"timeout"`
}

type RedisConfig struct {
	Addr string `yaml:"addr"`
}

type PostgresConfig struct {
	DSNEnv string `yaml:"dsn_env"`
	DSN    string `yaml:"-"`
}

type UpstreamConfig struct {
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
	// Dialect selects how request and response bodies are parsed:
	// "openai" (chat + completions) or "anthropic" (messages).
	Dialect   string        `yaml:"dialect"`
	APIKeyEnv string        `yaml:"api_key_env"`
	APIKey    string        `yaml:"-"`
	Timeout   time.Duration `yaml:"timeout"`
}

type MCPServer struct {
	Name    string        `yaml:"name"`
	URL     string        `yaml:"url"`
	Timeout time.Duration `yaml:"timeout"`
}

type TenantConfig struct {
	ID string `yaml:"id"`
	// Upstreams maps a dialect ("openai", "anthropic") to an upstream name.
	Upstreams map[string]string `yaml:"upstreams"`
	Keys      []KeyConfig       `yaml:"keys"`
	Policy    policy.Policy     `yaml:"policy"`
}

type KeyConfig struct {
	ID     string `yaml:"id"`
	SHA256 string `yaml:"sha256"`
	Role   string `yaml:"role"`
}

type Limits struct {
	MaxBodyBytes int64 `yaml:"max_body_bytes"`
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
var hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, err
	}
	return Parse(b, os.Getenv)
}

// Parse decodes YAML, applies defaults, resolves env references and validates.
// Unknown fields are rejected so a typo in a policy key cannot silently
// disable a control.
func Parse(b []byte, getenv func(string) string) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c.defaults()
	for i := range c.Upstreams {
		if env := c.Upstreams[i].APIKeyEnv; env != "" {
			c.Upstreams[i].APIKey = getenv(env)
		}
	}
	if c.Postgres.DSNEnv != "" {
		c.Postgres.DSN = getenv(c.Postgres.DSNEnv)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) defaults() {
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.AdminListen == "" {
		c.AdminListen = ":9090"
	}
	if c.Detector.Timeout == 0 {
		c.Detector.Timeout = 150 * time.Millisecond
	}
	if c.Limits.MaxBodyBytes == 0 {
		c.Limits.MaxBodyBytes = 2 << 20
	}
	for i := range c.Upstreams {
		if c.Upstreams[i].Dialect == "" {
			c.Upstreams[i].Dialect = "openai"
		}
		if c.Upstreams[i].Timeout == 0 {
			c.Upstreams[i].Timeout = 120 * time.Second
		}
	}
	for i := range c.MCPServers {
		if c.MCPServers[i].Timeout == 0 {
			c.MCPServers[i].Timeout = 30 * time.Second
		}
	}
	for i := range c.Tenants {
		c.Tenants[i].Policy.ApplyDefaults()
	}
}

func (c *Config) validate() error {
	var errs []error
	ups := map[string]bool{}
	dialects := map[string]string{}
	for _, u := range c.Upstreams {
		dialects[u.Name] = u.Dialect
		if !idRe.MatchString(u.Name) {
			errs = append(errs, fmt.Errorf("upstream %q: invalid name", u.Name))
		}
		if ups[u.Name] {
			errs = append(errs, fmt.Errorf("upstream %q: duplicate", u.Name))
		}
		ups[u.Name] = true
		if err := checkURL(u.URL); err != nil {
			errs = append(errs, fmt.Errorf("upstream %q: %w", u.Name, err))
		}
		if u.Dialect != "openai" && u.Dialect != "anthropic" {
			errs = append(errs, fmt.Errorf("upstream %q: dialect must be openai or anthropic", u.Name))
		}
	}
	mcps := map[string]bool{}
	for _, m := range c.MCPServers {
		if !idRe.MatchString(m.Name) || mcps[m.Name] {
			errs = append(errs, fmt.Errorf("mcp server %q: invalid or duplicate name", m.Name))
		}
		mcps[m.Name] = true
		if err := checkURL(m.URL); err != nil {
			errs = append(errs, fmt.Errorf("mcp server %q: %w", m.Name, err))
		}
	}
	tenants := map[string]bool{}
	keys := map[string]bool{}
	for i := range c.Tenants {
		t := &c.Tenants[i]
		if !idRe.MatchString(t.ID) || tenants[t.ID] {
			errs = append(errs, fmt.Errorf("tenant %q: invalid or duplicate id", t.ID))
		}
		tenants[t.ID] = true
		for d, name := range t.Upstreams {
			if !ups[name] {
				errs = append(errs, fmt.Errorf("tenant %q: unknown upstream %q", t.ID, name))
			} else if dialects[name] != d {
				errs = append(errs, fmt.Errorf("tenant %q: upstream %q is %s, not %s", t.ID, name, dialects[name], d))
			}
		}
		for _, k := range t.Keys {
			if !idRe.MatchString(k.ID) || keys[k.ID] {
				errs = append(errs, fmt.Errorf("tenant %q key %q: invalid or duplicate id", t.ID, k.ID))
			}
			keys[k.ID] = true
			if !hexRe.MatchString(k.SHA256) {
				errs = append(errs, fmt.Errorf("tenant %q key %q: sha256 must be 64 lowercase hex chars", t.ID, k.ID))
			}
			switch k.Role {
			case "app", "analyst", "admin":
			default:
				errs = append(errs, fmt.Errorf("tenant %q key %q: role must be app, analyst or admin", t.ID, k.ID))
			}
		}
		if err := t.Policy.Validate(mcps); err != nil {
			errs = append(errs, fmt.Errorf("tenant %q: %w", t.ID, err))
		}
	}
	if c.Detector.URL != "" {
		if err := checkURL(c.Detector.URL); err != nil {
			errs = append(errs, fmt.Errorf("detector: %w", err))
		}
	}
	return errors.Join(errs...)
}

func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("url %q must be http or https", s)
	}
	if u.Host == "" {
		return fmt.Errorf("url %q has no host", s)
	}
	return nil
}
