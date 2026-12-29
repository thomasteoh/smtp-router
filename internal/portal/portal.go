// Package portal implements the admin web console: an OpenID Connect
// authorization-code login, a server-side session, and the embedded page that
// drives the admin API with that session.
package portal

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/thomasteoh/smtp-router/internal/config"
	"github.com/thomasteoh/smtp-router/internal/oidc"
	"github.com/thomasteoh/smtp-router/web"
	"golang.org/x/oauth2"
)

const (
	sessionCookie = "smtp_router_sess"
	loginCookie   = "smtp_router_login"
	sessionTTL    = 12 * time.Hour
	loginTTL      = 10 * time.Minute
)

// defaultBrand is used for every brand field left empty.
var defaultBrand = config.Brand{
	Name:   "smtp-router",
	Colour: "#1f6feb",
	Accent: "#1a5fcc",
	Paper:  "#fafafa",
	Ink:    "#1a2027",
}

var page = template.Must(template.New("index").Parse(string(web.IndexHTML())))

// Config carries the OIDC settings needed to drive the login flow.
type Config struct {
	ClientID     string
	ClientSecret string
	Scopes       []string // empty = openid, profile, email
	RedirectURL  string
	Brand        config.Brand // empty fields fall back to defaultBrand
}

// session is a signed-in admin. The ID token is kept only as the logout hint.
type session struct {
	idToken string
	email   string
	name    string
	expiry  time.Time
}

// Verifier is what the portal needs from the OIDC verifier.
type Verifier interface {
	Verify(ctx context.Context, raw string) (claims map[string]any, admin bool, err error)
	Endpoints(ctx context.Context) (oidc.Endpoints, error)
}

// Portal is the admin web UI server.
type Portal struct {
	cfg      Config
	verifier Verifier
	origin   *http.CrossOriginProtection
	// exchange swaps the code for tokens; replaced in tests.
	exchange func(ctx context.Context, oc *oauth2.Config, code string, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error)

	mu       sync.Mutex
	sessions map[string]session
}

// New builds a Portal. The verifier is the router's own, so the same
// admin-role check applies to the web login and to bearer tokens.
func New(cfg Config, verifier Verifier) *Portal {
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	b := &cfg.Brand
	for _, f := range []struct {
		dst *string
		def string
	}{
		{&b.Name, defaultBrand.Name}, {&b.Colour, defaultBrand.Colour}, {&b.Accent, defaultBrand.Accent},
		{&b.Paper, defaultBrand.Paper}, {&b.Ink, defaultBrand.Ink}, {&b.LogoURL, "/logo.svg"},
	} {
		if *f.dst == "" {
			*f.dst = f.def
		}
	}
	return &Portal{
		cfg:      cfg,
		verifier: verifier,
		origin:   http.NewCrossOriginProtection(),
		exchange: func(ctx context.Context, oc *oauth2.Config, code string, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
			return oc.Exchange(ctx, code, opts...)
		},
		sessions: map[string]session{},
	}
}

// Handler returns the portal's routes on their own mux.
func (p *Portal) Handler() http.Handler {
	mux := http.NewServeMux()
	p.Register(mux)
	return mux
}

// Register adds the portal's routes to an existing ServeMux.
func (p *Portal) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", p.handlePortal)
	mux.HandleFunc("GET /login", p.handleLogin)
	mux.HandleFunc("GET /callback", p.handleCallback)
	mux.HandleFunc("GET /logout", p.handleLogout)
	mux.HandleFunc("GET /logo.svg", asset("logo.svg", "image/svg+xml"))
	mux.HandleFunc("GET /favicon.ico", asset("favicon.png", "image/png"))
}

// Authorized reports whether the request comes from the console with a live
// admin session. Requests that another site made with the user's cookie are
// refused.
func (p *Portal) Authorized(r *http.Request) bool {
	if _, ok := p.session(r); !ok {
		return false
	}
	return p.origin.Check(r) == nil
}

func (p *Portal) session(r *http.Request) (session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return session{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[c.Value]
	return s, ok && time.Now().Before(s.expiry)
}

// oauth builds the OAuth2 client from the provider's discovery document.
func (p *Portal) oauth(ctx context.Context) (*oauth2.Config, error) {
	e, err := p.verifier.Endpoints(ctx)
	if err != nil {
		return nil, err
	}
	return &oauth2.Config{
		ClientID:     p.cfg.ClientID,
		ClientSecret: p.cfg.ClientSecret,
		RedirectURL:  p.cfg.RedirectURL,
		Scopes:       p.cfg.Scopes,
		Endpoint:     oauth2.Endpoint{AuthURL: e.AuthURL, TokenURL: e.TokenURL},
	}, nil
}

// handlePortal serves the console, or redirects to /login without a session.
func (p *Portal) handlePortal(w http.ResponseWriter, r *http.Request) {
	sess, ok := p.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; img-src 'self' https: data:; "+
		"style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	data := struct {
		Email, Name string
		Brand       config.Brand
	}{sess.email, sess.name, p.cfg.Brand}
	if err := page.ExecuteTemplate(w, "index", data); err != nil {
		log.Printf("portal render: %v", err)
	}
}

// handleLogin starts the authorization-code flow with PKCE. The state, nonce
// and PKCE verifier live in a short-lived cookie, which ties the callback to
// the browser that started the login.
func (p *Portal) handleLogin(w http.ResponseWriter, r *http.Request) {
	oc, err := p.oauth(r.Context())
	if err != nil {
		log.Printf("login: %v", err)
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}
	state, nonce, verifier := randomToken(), randomToken(), oauth2.GenerateVerifier()
	setCookie(w, loginCookie, state+"."+nonce+"."+verifier, loginTTL)
	// prompt=login asks for credentials every time. Without it, a user who has
	// logged out is signed straight back in from the provider's own session.
	http.Redirect(w, r, oc.AuthCodeURL(state,
		oauth2.SetAuthURLParam("prompt", "login"),
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

// handleCallback exchanges the code, verifies the ID token, checks the admin
// role, and starts a session.
func (p *Portal) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		// #nosec G706 -- %q escapes line breaks and control characters.
		log.Printf("login: provider returned error %q", e)
		http.Error(w, "authentication failed", http.StatusForbidden)
		return
	}
	code := q.Get("code")
	if code == "" {
		http.Error(w, "missing code", http.StatusBadRequest)
		return
	}
	c, err := r.Cookie(loginCookie)
	if err != nil {
		http.Error(w, "login expired, go to /login to start again", http.StatusBadRequest)
		return
	}
	setCookie(w, loginCookie, "", -1)
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 || !equal(parts[0], q.Get("state")) {
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}
	nonce, verifier := parts[1], parts[2]

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	fail := func(what string, err error) {
		log.Printf("login: %s: %v", what, err)
		http.Error(w, "authentication failed", http.StatusInternalServerError)
	}
	oc, err := p.oauth(ctx)
	if err != nil {
		fail("discovery", err)
		return
	}
	tok, err := p.exchange(ctx, oc, code, oauth2.VerifierOption(verifier))
	if err != nil {
		fail("token exchange", err)
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	claims, admin, err := p.verifier.Verify(ctx, raw)
	if err != nil {
		fail("id token", err)
		return
	}
	if !equal(claimString(claims, "nonce"), nonce) {
		http.Error(w, "invalid nonce", http.StatusBadRequest)
		return
	}
	if !admin {
		log.Printf("login: user %q lacks the admin role", claimString(claims, "sub"))
		http.Error(w, "forbidden: admin role required", http.StatusForbidden)
		return
	}

	id, now := randomToken(), time.Now()
	p.mu.Lock()
	for k, v := range p.sessions {
		if now.After(v.expiry) {
			delete(p.sessions, k)
		}
	}
	p.sessions[id] = session{
		idToken: raw,
		email:   claimString(claims, "email"),
		name:    claimString(claims, "name"),
		expiry:  now.Add(sessionTTL),
	}
	p.mu.Unlock()
	setCookie(w, sessionCookie, id, sessionTTL)
	http.Redirect(w, r, "/", http.StatusFound)
}

// handleLogout ends the local session, then the provider's session if it has
// a logout endpoint. The provider sends the browser back to /logout, which
// finds no session and goes to the site root, so there is no redirect loop.
func (p *Portal) handleLogout(w http.ResponseWriter, r *http.Request) {
	var hint string
	if c, err := r.Cookie(sessionCookie); err == nil {
		p.mu.Lock()
		hint = p.sessions[c.Value].idToken
		delete(p.sessions, c.Value)
		p.mu.Unlock()
	}
	setCookie(w, sessionCookie, "", -1)
	target := "/"
	if hint != "" {
		if e, err := p.verifier.Endpoints(r.Context()); err != nil {
			log.Printf("logout: %v", err)
		} else if u, err := url.Parse(e.EndSessionURL); err == nil && e.EndSessionURL != "" {
			q := u.Query()
			q.Set("id_token_hint", hint)
			q.Set("post_logout_redirect_uri", strings.TrimSuffix(p.cfg.RedirectURL, "/callback")+"/logout")
			u.RawQuery = q.Encode()
			target = u.String()
		}
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// asset serves an embedded file (public, cached).
func asset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(web.Asset(name))
	}
}

// setCookie sets a cookie, or deletes it when ttl is negative. SameSite=Lax is
// needed because the provider's redirect to /callback is a cross-site GET.
func setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	age := int(ttl.Seconds())
	if ttl < 0 {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: age,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

func claimString(claims map[string]any, key string) string {
	v, _ := claims[key].(string)
	return v
}

func equal(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}
