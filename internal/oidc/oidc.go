// Package oidc verifies tokens from an OpenID Connect provider for human
// admin access, and gates admin routes by a role claim.
package oidc

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
)

// defaultRolesClaims are tried in order when no roles claim is configured:
// a flat "roles" claim, then the namespaced claim used by Zitadel, whose
// value is an object keyed by role name.
var defaultRolesClaims = []string{"roles", "urn:zitadel:iam:org:project:roles"}

// Verifier verifies OIDC tokens from a configured issuer.
type Verifier struct {
	mu   sync.Mutex
	prov *oidc.Provider
	cfg  Config
}

// Config carries the OIDC settings.
type Config struct {
	Issuer     string
	ClientID   string
	AdminRole  string
	RolesClaim string // empty = defaultRolesClaims
}

// Endpoints are the provider URLs the login flow needs.
type Endpoints struct {
	AuthURL       string
	TokenURL      string
	EndSessionURL string // empty when the provider has no logout endpoint
}

// New builds a Verifier with the given config.
func New(cfg Config) *Verifier {
	return &Verifier{cfg: cfg}
}

// Endpoints returns the provider's endpoints from its discovery document.
func (v *Verifier) Endpoints(ctx context.Context) (Endpoints, error) {
	p, err := v.provider(ctx)
	if err != nil {
		return Endpoints{}, err
	}
	var extra struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if err := p.Claims(&extra); err != nil {
		return Endpoints{}, fmt.Errorf("oidc discovery: %w", err)
	}
	e := p.Endpoint()
	return Endpoints{AuthURL: e.AuthURL, TokenURL: e.TokenURL, EndSessionURL: extra.EndSession}, nil
}

// Verify checks an ID token's signature, issuer, audience and expiry, then
// returns the claims and whether the token carries the admin role.
func (v *Verifier) Verify(ctx context.Context, raw string) (claims map[string]any, admin bool, err error) {
	return v.verify(ctx, raw, &oidc.Config{ClientID: v.cfg.ClientID})
}

// VerifyAccess checks a JWT access token. Access tokens often name an API
// rather than the client in "aud", so this also accepts a token whose "azp" or
// "client_id" is this client. A token issued to another application on the
// same provider is refused.
func (v *Verifier) VerifyAccess(ctx context.Context, raw string) (claims map[string]any, admin bool, err error) {
	claims, admin, err = v.verify(ctx, raw, &oidc.Config{SkipClientIDCheck: true})
	if err != nil {
		return nil, false, err
	}
	if !issuedTo(claims, v.cfg.ClientID) {
		return nil, false, fmt.Errorf("access token was not issued to client %q", v.cfg.ClientID)
	}
	return claims, admin, nil
}

func (v *Verifier) verify(ctx context.Context, raw string, cfg *oidc.Config) (map[string]any, bool, error) {
	p, err := v.provider(ctx)
	if err != nil {
		return nil, false, err
	}
	tok, err := p.Verifier(cfg).Verify(ctx, raw)
	if err != nil {
		return nil, false, fmt.Errorf("verify token: %w", err)
	}
	var c map[string]any
	if err := tok.Claims(&c); err != nil {
		return nil, false, fmt.Errorf("read claims: %w", err)
	}
	return c, hasRole(c, v.cfg.RolesClaim, v.cfg.AdminRole), nil
}

// provider lazily initialises the OIDC provider, caching on success.
func (v *Verifier) provider(ctx context.Context) (*oidc.Provider, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.prov != nil {
		return v.prov, nil
	}
	p, err := oidc.NewProvider(ctx, v.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc provider: %w", err)
	}
	v.prov = p
	return p, nil
}

// issuedTo reports whether aud, azp or client_id names the client.
func issuedTo(c map[string]any, clientID string) bool {
	if clientID == "" {
		return false
	}
	return slices.Contains(names(c["aud"]), clientID) || c["azp"] == clientID || c["client_id"] == clientID
}

// hasRole reports whether the claims carry role. It fails closed: with no
// role configured nobody is an admin.
func hasRole(c map[string]any, claim, role string) bool {
	if role == "" {
		return false
	}
	if claim != "" {
		return slices.Contains(names(lookup(c, claim)), role)
	}
	for _, d := range defaultRolesClaims {
		if slices.Contains(names(c[d]), role) {
			return true
		}
	}
	return false
}

// lookup finds a claim by exact name, then as a dotted path.
func lookup(c map[string]any, claim string) any {
	if v, ok := c[claim]; ok {
		return v
	}
	var cur any = c
	for _, part := range strings.Split(claim, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

// names reads a claim that may be a string, a list, or an object keyed by name.
func names(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case map[string]any:
		var out []string
		for k := range t {
			out = append(out, k)
		}
		return out
	}
	return nil
}
