package oidc

import "testing"

func TestHasRole(t *testing.T) {
	flat := map[string]any{"roles": []any{"mail-admin", "docs"}}
	object := map[string]any{"urn:zitadel:iam:org:project:roles": map[string]any{
		"mail-admin": map[string]any{"123": "example.com"},
	}}
	nested := map[string]any{"realm_access": map[string]any{"roles": []any{"mail-admin"}}}
	dotted := map[string]any{"https://example.com/roles": []any{"mail-admin"}}
	cases := []struct {
		name        string
		claims      map[string]any
		claim, role string
		want        bool
	}{
		{"flat", flat, "", "mail-admin", true},
		{"flat, other role", flat, "", "other", false},
		{"object keys", object, "", "mail-admin", true},
		{"object, other role", object, "", "other", false},
		{"nested path", nested, "realm_access.roles", "mail-admin", true},
		{"nested needs configuring", nested, "", "mail-admin", false},
		{"claim name containing dots", dotted, "https://example.com/roles", "mail-admin", true},
		{"configured claim replaces defaults", flat, "groups", "mail-admin", false},
		{"single string", map[string]any{"groups": "mail-admin"}, "groups", "mail-admin", true},
		{"no claims", map[string]any{}, "", "mail-admin", false},
		{"no role configured fails closed", flat, "", "", false},
	}
	for _, c := range cases {
		if got := hasRole(c.claims, c.claim, c.role); got != c.want {
			t.Errorf("%s: hasRole = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestIssuedTo(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]any
		want   bool
	}{
		{"aud string", map[string]any{"aud": "router"}, true},
		{"aud list", map[string]any{"aud": []any{"api", "router"}}, true},
		{"azp", map[string]any{"aud": "api", "azp": "router"}, true},
		{"client_id", map[string]any{"client_id": "router"}, true},
		{"another app", map[string]any{"aud": "wiki", "azp": "wiki"}, false},
		{"nothing", map[string]any{}, false},
	}
	for _, c := range cases {
		if got := issuedTo(c.claims, "router"); got != c.want {
			t.Errorf("%s: issuedTo = %v, want %v", c.name, got, c.want)
		}
	}
	if issuedTo(map[string]any{}, "") {
		t.Error("empty client id must not match")
	}
}
