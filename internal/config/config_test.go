package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSaveAtomic verifies Save writes via a temp file + rename, leaves no
// temp artifacts, and preserves mode 0600. A crash mid-write must not leave a
// truncated config.json (the only copy of provider creds and admin settings).
func TestSaveAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c := &Config{
		AdminToken: "secret",
		Allowlist:  []string{"*@example.com"},
	}
	if err := c.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if string(b) == "" {
		t.Fatal("saved config is empty")
	}
	// Mode preserved 0600.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
	// No leftover temp files in the directory.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if e.Name() != "config.json" {
			t.Fatalf("unexpected leftover file: %s", e.Name())
		}
	}
	// Overwrite works (rename path).
	if err := c.Save(path); err != nil {
		t.Fatalf("second save: %v", err)
	}
}

// TestSaveKeepsEnvironmentOutOfFile verifies values from the environment are
// used but never written to the config file.
func TestSaveKeepsEnvironmentOutOfFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"default_rate":{"day":5,"month":50}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMTP_ROUTER_CONFIG", path)
	t.Setenv("SMTP_ROUTER_ADMIN_TOKEN", "from-env")
	t.Setenv("SMTP_ROUTER_DEFAULT_DAY", "7")
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.AdminToken != "from-env" || c.DefaultRate != (Rate{7, 50}) {
		t.Fatalf("config = %+v", c)
	}
	c.Denylist = []string{"x@example.com"}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "from-env") || strings.Contains(string(b), `"day": 7`) || !strings.Contains(string(b), "x@example.com") {
		t.Fatalf("saved config = %s", b)
	}
	t.Setenv("SMTP_ROUTER_DEFAULT_DAY", "lots")
	if _, err := Load(""); err == nil {
		t.Fatal("a non-numeric limit must be refused")
	}
}

func TestValidate(t *testing.T) {
	oidc := func(role string) *OIDC {
		return &OIDC{Issuer: "https://idp.example.com", ClientID: "c", RedirectURL: "https://mail.example.com/callback", AdminRole: role}
	}
	cases := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"empty but for the token", Config{AdminToken: "t"}, true},
		{"no admin token", Config{}, false},
		{"oidc", Config{AdminToken: "t", OIDC: oidc("admin")}, true},
		{"oidc without a role lets everyone in", Config{AdminToken: "t", OIDC: oidc("")}, false},
		{"short retention breaks monthly quotas", Config{AdminToken: "t", RetentionDays: 7}, false},
		{"unknown provider in allocation", Config{AdminToken: "t", Accounts: map[string]Account{"a@example.com": {Allocation: []AllocEntry{{Name: "p"}}}}}, false},
	}
	for _, c := range cases {
		if err := c.cfg.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	c, err := Load("../../config.json.example")
	if err != nil {
		t.Fatal(err)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if w := c.Warnings(); len(w) != 0 {
		t.Fatalf("warnings = %v", w)
	}
}

func TestLookupAccountIgnoresCase(t *testing.T) {
	c := Config{Accounts: map[string]Account{"Alerts@Example.com": {Provider: "p"}}}
	c.Normalize()
	if _, ok := c.LookupAccount("ALERTS@example.com"); !ok {
		t.Fatal("account not found")
	}
}
