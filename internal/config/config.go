// Package config loads the smtp-router configuration from a JSON file and
// environment variables. It defines the providers, accounts, rate limits, rules,
// clients (API keys), webhooks, and OIDC settings the router operates with.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Provider is an upstream delivery provider: either SMTP (host/port/auth,
// tls/starttls) or an HTTP API (url/token/method).
type Provider struct {
	Name     string `json:"name"`
	Type     string `json:"type"` // "smtp" or "api"
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Auth     string `json:"auth"` // SMTP username:password or API token
	URL      string `json:"url"`
	Token    string `json:"token"`
	Method   string `json:"method"`
	TLS      bool   `json:"tls"`      // implicit TLS (SMTPS, port 465)
	StartTLS bool   `json:"starttls"` // upgrade to TLS after EHLO (port 587)
}

// Rate is a per-account quota. Day and Month are independent counters so a
// provider's different restrictions can be accommodated.
type Rate struct {
	Day   int `json:"day"`
	Month int `json:"month"`
}

// AllocEntry is one weighted provider in an account's allocation list.
type AllocEntry struct {
	Name   string `json:"name"`
	Weight int    `json:"weight"` // relative weight (0 = treated as 1)
}

// Account is a sending account (a `from` address) plus its provider routing
// and per-account rate limits. Either Provider (single) or Allocation
// (weighted list) is used for delivery.
type Account struct {
	From       string       `json:"from"`
	Provider   string       `json:"provider"`
	Allocation []AllocEntry `json:"allocation,omitempty"` // weighted providers
	Rate       Rate         `json:"rate"`
}

// Webhook is an outgoing notification endpoint, fired on send outcome.
type Webhook struct {
	URL    string   `json:"url"`
	Events []string `json:"events"`
	Secret string   `json:"secret"`
}

// Client is a per-client API key and its metadata. AllowedFrom optionally
// restricts the from addresses the client may send from (empty = any
// allowlisted account).
type Client struct {
	Name        string   `json:"name"`
	Key         string   `json:"key"` // generated, stored hashed
	Note        string   `json:"note"`
	AllowedFrom []string `json:"allowed_from,omitempty"`
}

// OIDC configures human admin access through any OpenID Connect provider that
// supports discovery.
type OIDC struct {
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes"`
	AdminRole    string   `json:"admin_role"`
	RedirectURL  string   `json:"redirect_url"`
	// RolesClaim names the claim that holds the user's roles. A dotted path
	// such as "realm_access.roles" reaches into nested claims. Empty tries
	// the well-known claims in the oidc package.
	RolesClaim string `json:"roles_claim,omitempty"`
}

// Queue is the asynchronous send queue tuning.
type Queue struct {
	Enabled    bool   `json:"enabled"`     // async send path (default off)
	Workers    int    `json:"workers"`     // worker pool size
	Batch      int    `json:"batch"`       // jobs claimed per worker per round
	MaxSize    int    `json:"max_size"`    // max queued jobs (0 = unlimited)
	MaxRetries int    `json:"max_retries"` // delivery attempts before a job is dead
	RetryBase  int    `json:"retry_base"`  // initial backoff (seconds)
	DBPath     string `json:"db_path"`     // queue sqlite path
}

// Config is the full router configuration.
type Config struct {
	// Hostname is the name the router uses in EHLO, in its SMTP banner and in
	// Message-ID headers. Empty uses the machine's hostname.
	Hostname   string             `json:"hostname,omitempty"`
	Providers  []Provider         `json:"providers"`
	Accounts   map[string]Account `json:"accounts"`
	Allowlist  []string           `json:"allowlist"`
	Denylist   []string           `json:"denylist"`
	Clients    map[string]Client  `json:"clients"`
	Webhooks   []Webhook          `json:"webhooks"`
	OIDC       *OIDC              `json:"oidc,omitempty"`
	AdminToken string             `json:"admin_token,omitempty"`
	// DefaultRate applies when an account has no explicit Rate.
	DefaultRate Rate  `json:"default_rate"`
	Queue       Queue `json:"queue,omitempty"`

	// RetentionDays deletes audit rows and finished queue jobs older than
	// this many days (0 = keep forever).
	RetentionDays int `json:"retention_days,omitempty"`

	// Brand is the configurable UI branding. All fields optional; empty falls
	// back to the embedded defaults. Colour is the primary accent; Accent is
	// the secondary accent; Paper is the page background; Ink is the text.
	Brand Brand `json:"brand,omitempty"`

	// file holds the values environment variables may override, as they were
	// in the config file. Save writes these back, so a secret passed in the
	// environment never ends up on disk.
	file *overridable
}

// overridable is the set of fields applyEnv can change.
type overridable struct {
	Hostname    string
	AdminToken  string
	DefaultRate Rate
	Brand       Brand
}

// Brand is the configurable UI branding for the admin console.
type Brand struct {
	Name        string `json:"name,omitempty"`
	Colour      string `json:"colour,omitempty"`
	Accent      string `json:"accent,omitempty"`
	Paper       string `json:"paper,omitempty"`
	Ink         string `json:"ink,omitempty"`
	LogoEnabled bool   `json:"logo_enabled"`
	LogoURL     string `json:"logo_url,omitempty"`
	Tagline     string `json:"tagline,omitempty"`
}

// ResolvePath returns path, or $SMTP_ROUTER_CONFIG when path is empty.
func ResolvePath(path string) string {
	if path == "" {
		return os.Getenv("SMTP_ROUTER_CONFIG")
	}
	return path
}

// Load reads the config from the JSON file at ResolvePath(path). Values may also be supplied via
// environment variables (SMTP_ROUTER_*), which override file values.
func Load(path string) (*Config, error) {
	cfg := &Config{}
	path = ResolvePath(path)
	if path != "" {
		// #nosec G703,G304 -- path comes from the -config CLI flag or
		// SMTP_ROUTER_CONFIG env, not from HTTP input. No untrusted traversal.
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		if err := json.Unmarshal(b, cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	}
	cfg.file = &overridable{cfg.Hostname, cfg.AdminToken, cfg.DefaultRate, cfg.Brand}
	if err := applyEnv(cfg); err != nil {
		return nil, err
	}
	if cfg.DefaultRate.Day == 0 && cfg.DefaultRate.Month == 0 {
		cfg.DefaultRate = Rate{Day: 200, Month: 2000}
	}
	return cfg, nil
}

func applyEnv(cfg *Config) error {
	if v := os.Getenv("SMTP_ROUTER_HOSTNAME"); v != "" {
		cfg.Hostname = v
	}
	if v := os.Getenv("SMTP_ROUTER_ADMIN_TOKEN"); v != "" {
		cfg.AdminToken = v
	}
	if v := os.Getenv("SMTP_ROUTER_DEFAULT_DAY"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("SMTP_ROUTER_DEFAULT_DAY: %q is not a number", v)
		}
		cfg.DefaultRate.Day = n
	}
	if v := os.Getenv("SMTP_ROUTER_DEFAULT_MONTH"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("SMTP_ROUTER_DEFAULT_MONTH: %q is not a number", v)
		}
		cfg.DefaultRate.Month = n
	}
	if v := os.Getenv("SMTP_ROUTER_BRAND_NAME"); v != "" {
		cfg.Brand.Name = v
	}
	if v := os.Getenv("SMTP_ROUTER_BRAND_COLOUR"); v != "" {
		cfg.Brand.Colour = v
	}
	if v := os.Getenv("SMTP_ROUTER_BRAND_ACCENT"); v != "" {
		cfg.Brand.Accent = v
	}
	if v := os.Getenv("SMTP_ROUTER_BRAND_PAPER"); v != "" {
		cfg.Brand.Paper = v
	}
	if v := os.Getenv("SMTP_ROUTER_BRAND_INK"); v != "" {
		cfg.Brand.Ink = v
	}
	if v := os.Getenv("SMTP_ROUTER_BRAND_LOGO"); v != "" {
		cfg.Brand.LogoEnabled = v == "true" || v == "1" || v == "yes"
	}
	if v := os.Getenv("SMTP_ROUTER_BRAND_LOGO_URL"); v != "" {
		cfg.Brand.LogoURL = v
	}
	if v := os.Getenv("SMTP_ROUTER_BRAND_TAGLINE"); v != "" {
		cfg.Brand.Tagline = v
	}
	return nil
}

// Validate returns an error when the config is unusable or unsafe, such as a
// missing admin token. A config with no providers or accounts is valid, so
// they can be added later through the admin API.
func (c *Config) Validate() error {
	if c.AdminToken == "" {
		return fmt.Errorf("admin_token is required: set admin_token (or SMTP_ROUTER_ADMIN_TOKEN) ")
	}
	if c.RetentionDays != 0 && c.RetentionDays < 31 {
		return fmt.Errorf("retention_days must be 0 (keep forever) or at least 31: monthly quotas are restored from the audit log")
	}
	if c.OIDC != nil {
		if c.OIDC.Issuer == "" || c.OIDC.ClientID == "" || c.OIDC.RedirectURL == "" {
			return fmt.Errorf("oidc: issuer, client_id and redirect_url are required")
		}
		if c.OIDC.AdminRole == "" {
			return fmt.Errorf("oidc: admin_role is required, otherwise every user of the identity provider would be an admin")
		}
	}
	for _, p := range c.Providers {
		if err := p.Validate(); err != nil {
			return err
		}
	}
	// Allocation entries must reference configured providers.
	for from, a := range c.Accounts {
		for _, e := range a.Allocation {
			if e.Name == "" {
				return fmt.Errorf("account %q: allocation entry with empty provider name", from)
			}
			if c.ProviderNamed(e.Name) == nil {
				return fmt.Errorf("account %q: allocation references unknown provider %q", from, e.Name)
			}
		}
	}
	return nil
}

// Validate checks that a provider has the fields its type needs.
func (p Provider) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("provider name required")
	}
	switch p.Type {
	case "smtp":
		if p.Host == "" {
			return fmt.Errorf("provider %q: smtp host required", p.Name)
		}
	case "api":
		if p.URL == "" {
			return fmt.Errorf("provider %q: api url required", p.Name)
		}
	default:
		return fmt.Errorf("provider %q: unsupported type %q", p.Name, p.Type)
	}
	return nil
}

// Warnings lists problems that stop some mail from sending but do not stop
// the router from running.
func (c *Config) Warnings() []string {
	var out []string
	if len(c.Providers) == 0 {
		out = append(out, "no providers configured: nothing can be sent")
	}
	if len(c.Accounts) == 0 {
		out = append(out, "no accounts configured: nothing can be sent")
	}
	if len(c.Allowlist) == 0 {
		out = append(out, "allowlist is empty: every sender is refused")
	}
	for from, a := range c.Accounts {
		if len(a.Allocation) == 0 && c.ProviderNamed(a.Provider) == nil {
			out = append(out, fmt.Sprintf("account %q uses unknown provider %q", from, a.Provider))
		}
	}
	return out
}

// Save writes the config back to the file at path (used by admin mutations so
// changes survive restart).
func (c *Config) Save(path string) error {
	if path == "" {
		return fmt.Errorf("no config path to save")
	}
	out := *c
	if c.file != nil {
		out.Hostname, out.AdminToken = c.file.Hostname, c.file.AdminToken
		out.DefaultRate, out.Brand = c.file.DefaultRate, c.file.Brand
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	// Atomic write: create a temp file in the same directory, write+fsync it,
	// then rename over the target. A crash mid-write leaves the old config
	// intact instead of a truncated/corrupt config.json (the only copy of
	// provider creds and admin settings).
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("rename temp config: %w", err)
	}
	return nil
}

// LookupAccount resolves a from address to its account, ignoring case. It
// relies on Normalize having lower-cased the keys.
func (c *Config) LookupAccount(from string) (Account, bool) {
	a, ok := c.Accounts[strings.ToLower(from)]
	return a, ok
}

// ProviderNamed returns the named provider, or nil.
func (c *Config) ProviderNamed(name string) *Provider {
	for i := range c.Providers {
		if c.Providers[i].Name == name {
			return &c.Providers[i]
		}
	}
	return nil
}

// Normalize trims allowlist/denylist entries, lower-cases account keys, and
// fills in the hostname.
func (c *Config) Normalize() {
	if c.Hostname == "" {
		c.Hostname, _ = os.Hostname()
	}
	accounts := make(map[string]Account, len(c.Accounts))
	for from, a := range c.Accounts {
		accounts[strings.ToLower(strings.TrimSpace(from))] = a
	}
	c.Accounts = accounts
	for i := range c.Allowlist {
		c.Allowlist[i] = strings.TrimSpace(c.Allowlist[i])
	}
	for i := range c.Denylist {
		c.Denylist[i] = strings.TrimSpace(c.Denylist[i])
	}
}
