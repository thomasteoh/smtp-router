package portal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/thomasteoh/smtp-router/internal/config"
	"github.com/thomasteoh/smtp-router/internal/oidc"
	"golang.org/x/oauth2"
)

// fakeVerifier implements Verifier for tests. It returns admin=true when raw
// is "admin-token" and admin=false otherwise.
type fakeVerifier struct{}

func (fakeVerifier) Verify(_ context.Context, raw string) (map[string]any, bool, error) {
	if raw == "admin-token" {
		return map[string]any{"email": "admin@example.com", "name": "Admin", "sub": "u1", "nonce": "test-nonce"}, true, nil
	}
	return map[string]any{"sub": "u2", "nonce": "test-nonce"}, false, nil
}

func (fakeVerifier) Endpoints(context.Context) (oidc.Endpoints, error) {
	return oidc.Endpoints{
		AuthURL:       "https://idp.example.com/authorize",
		TokenURL:      "https://idp.example.com/token",
		EndSessionURL: "https://idp.example.com/logout",
	}, nil
}

// callback builds a /callback request from a browser that started a login.
func callback(code string) *http.Request {
	req := httptest.NewRequest("GET", "/callback?code="+code+"&state=test-state", nil)
	req.AddCookie(&http.Cookie{Name: loginCookie, Value: "test-state.test-nonce.test-verifier"})
	return req
}

func newTestPortal() *Portal {
	return New(Config{
		ClientID:     "client",
		ClientSecret: "secret",
		Scopes:       []string{"openid", "profile", "email"},
		RedirectURL:  "https://mail.example.com/callback",
	}, fakeVerifier{})
}

// Brand is injected from config, never hardcoded: a custom brand changes the
// wordmark and accent in the portal shell, and the logo is omitted when
// disabled. A session is seeded so / renders the portal.
func TestBrandConfigDriven(t *testing.T) {
	p := newTestPortal()
	p.cfg.Brand = config.Brand{Name: "acme", Colour: "#123456", Paper: "#EEEEEE", Ink: "#111111", LogoEnabled: false}
	// Seed a valid session.
	p.mu.Lock()
	p.sessions["tok"] = session{email: "a@b.c", name: "A", expiry: time.Now().Add(time.Hour)}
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
	if !strings.Contains(loc, "https://idp.example.com/authorize") {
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
	p.exchange = func(ctx context.Context, _ *oauth2.Config, code string, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
		if code != "good-code" {
			t.Fatalf("exchange code = %q", code)
		}
		return (&oauth2.Token{}).WithExtra(map[string]any{"id_token": "admin-token"}), nil
	}

	rec := httptest.NewRecorder()
	req := callback("good-code")
	p.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/" {
		t.Fatalf("location = %q, want /", got)
	}
	set := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		set[c.Name] = c
	}
	if c := set[loginCookie]; c == nil || c.MaxAge >= 0 {
		t.Fatalf("login cookie not cleared: %v", c)
	}
	sess := set[sessionCookie]
	if sess == nil || !sess.HttpOnly || !sess.Secure {
		t.Fatalf("expected a secure session cookie, got %v", sess)
	}

	// The session works for console requests, but not for ones another site
	// makes with the user's cookie.
	api := httptest.NewRequest("POST", "/admin/clients", nil)
	api.AddCookie(sess)
	api.Header.Set("Sec-Fetch-Site", "same-origin")
	if !p.Authorized(api) {
		t.Fatal("console request refused")
	}
	for _, site := range []string{"cross-site", "same-site"} {
		api.Header.Set("Sec-Fetch-Site", site)
		if p.Authorized(api) {
			t.Fatalf("%s request accepted", site)
		}
	}

	// Logout ends the session and goes on to the provider's logout page.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/logout", nil)
	req.AddCookie(sess)
	p.Handler().ServeHTTP(rec, req)
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "https://idp.example.com/logout?") || !strings.Contains(loc, "id_token_hint=admin-token") {
		t.Fatalf("logout location = %q", loc)
	}
	api.Header.Set("Sec-Fetch-Site", "same-origin")
	if p.Authorized(api) {
		t.Fatal("session still valid after logout")
	}
	// A second logout has no session and must not loop.
	rec = httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/logout", nil))
	if loc := rec.Header().Get("Location"); loc != "/" {
		t.Fatalf("second logout location = %q, want /", loc)
	}
}

// A code from someone else's login must not sign this browser in.
func TestCallbackBoundToBrowser(t *testing.T) {
	p := newTestPortal()
	p.exchange = func(context.Context, *oauth2.Config, string, ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
		return (&oauth2.Token{}).WithExtra(map[string]any{"id_token": "admin-token"}), nil
	}
	for name, cookie := range map[string]string{
		"no cookie":   "",
		"other state": "other.test-nonce.v",
		"other nonce": "test-state.other.v",
		"malformed":   "test-state",
	} {
		req := httptest.NewRequest("GET", "/callback?code=c&state=test-state", nil)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: loginCookie, Value: cookie})
		}
		rec := httptest.NewRecorder()
		p.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
	}
}

func TestCallbackRejectsNonAdmin(t *testing.T) {
	p := newTestPortal()
	p.exchange = func(ctx context.Context, _ *oauth2.Config, code string, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
		return (&oauth2.Token{}).WithExtra(map[string]any{"id_token": "non-admin-token"}), nil
	}

	rec := httptest.NewRecorder()
	req := callback("code")
	p.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}
