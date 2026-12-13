package portal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/thomasteoh/smtp-router/internal/config"
	"golang.org/x/oauth2"
)

// fakeVerifier implements Verifier for tests. It returns admin=true when raw
// is "admin-token" and admin=false otherwise.
type fakeVerifier struct{}

func (fakeVerifier) Verify(_ context.Context, raw string) (map[string]any, bool, error) {
	if raw == "admin-token" {
		return map[string]any{"email": "thomas@harmonicr.com", "name": "Thomas", "sub": "u1"}, true, nil
	}
	return nil, false, nil
}

func newTestPortal() *Portal {
	return New(Config{
		Issuer:       "https://auth.harmonicr.com",
		ClientID:     "client",
		ClientSecret: "secret",
		Scopes:       []string{"openid", "profile", "email"},
		AdminRole:    "admin",
		RedirectURL:  "https://smtp.harmonicr.com/callback",
	}, fakeVerifier{})
}

// Brand is injected from config, never hardcoded: a custom brand changes the
// wordmark and accent in the portal shell, and the logo is omitted when
// disabled. A session is seeded so / renders the portal.
func TestBrandConfigDriven(t *testing.T) {
	p := newTestPortal()
	p.brand = config.Brand{Name: "acme", Colour: "#123456", Paper: "#EEEEEE", Ink: "#111111", LogoEnabled: false}
	// Seed a valid session.
	p.mu.Lock()
	p.sessions["tok"] = session{email: "a@b.c", name: "A", roles: []string{"admin"}, expiry: time.Now().Add(time.Hour)}
	p.mu.Unlock()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: "smtp_router_sess", Value: "tok"})
	p.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, "acme") {
		t.Fatalf("wordmark not injected")
	}
	if !strings.Contains(body, "--bg: #EEEEEE") || !strings.Contains(body, "--text: #111111") {
		t.Fatalf("paper/ink not injected")
	}
	if !strings.Contains(body, "--accent: #123456") {
		t.Fatalf("colour not injected")
	}
	if strings.Contains(body, `src="/logo.svg"`) {
		t.Fatalf("logo shown but LogoEnabled=false")
	}
}

func TestPortalRedirectsWithoutSession(t *testing.T) {
	p := newTestPortal()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	p.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/login" {
		t.Fatalf("location = %q, want /login", got)
	}
}

func TestLoginRedirectsToAuthorize(t *testing.T) {
	p := newTestPortal()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/login", nil)
	p.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "/oauth/v2/authorize") {
		t.Fatalf("location = %q, want authorize endpoint", loc)
	}
	if !strings.Contains(loc, "state=") {
		t.Fatalf("location = %q, want state param", loc)
	}
}

func TestCallbackRejectsMissingCode(t *testing.T) {
	p := newTestPortal()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/callback", nil)
	p.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestCallbackRejectsInvalidState(t *testing.T) {
	p := newTestPortal()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/callback?code=x&state=bogus", nil)
	p.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// TestCallbackWithAdminSession exercises the full happy path with an injected
// token exchange: a valid state, an exchanged token carrying an ID token that
// verifies as admin, then a session cookie + redirect to /portal.
func TestCallbackWithAdminSession(t *testing.T) {
	p := newTestPortal()
	// Inject a fake exchange that returns an ID token.
	p.exchange = func(ctx context.Context, code string, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
		if code != "good-code" {
			t.Fatalf("exchange code = %q", code)
		}
		return (&oauth2.Token{}).WithExtra(map[string]any{"id_token": "admin-token"}), nil
	}
	state := "test-state"
	p.mu.Lock()
	p.states[state] = ""
	p.mu.Unlock()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/callback?code=good-code&state="+state, nil)
	p.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/" {
		t.Fatalf("location = %q, want /", got)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "smtp_router_sess" {
		t.Fatalf("expected session cookie, got %v", cookies)
	}
	// The state must be consumed.
	p.mu.Lock()
	_, ok := p.states[state]
	p.mu.Unlock()
	if ok {
		t.Fatal("state was not consumed")
	}
}

func TestCallbackRejectsNonAdmin(t *testing.T) {
	p := newTestPortal()
	p.exchange = func(ctx context.Context, code string, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
		return (&oauth2.Token{}).WithExtra(map[string]any{"id_token": "non-admin-token"}), nil
	}
	state := "test-state"
	p.mu.Lock()
	p.states[state] = ""
	p.mu.Unlock()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/callback?code=code&state="+state, nil)
	p.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}
