package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestAgainstIssuer runs the verifier against a real discovery document, key
// set and signed tokens.
func TestAgainstIssuer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth", "token_endpoint": srv.URL + "/tok",
			"jwks_uri": srv.URL + "/keys", "end_session_endpoint": srv.URL + "/end",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k",
			"n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	token := func(claims map[string]any) string {
		c := map[string]any{"iss": srv.URL, "exp": time.Now().Add(time.Hour).Unix(), "roles": []string{"admin"}}
		for k, v := range claims {
			c[k] = v
		}
		b, _ := json.Marshal(c)
		signed := enc([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + enc(b)
		sum := sha256.Sum256([]byte(signed))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return signed + "." + enc(sig)
	}

	v := New(Config{Issuer: srv.URL, ClientID: "router", AdminRole: "admin"})
	e, err := v.Endpoints(t.Context())
	if err != nil || e != (Endpoints{srv.URL + "/auth", srv.URL + "/tok", srv.URL + "/end"}) {
		t.Fatalf("endpoints = %+v %v", e, err)
	}
	cases := []struct {
		name       string
		tok        string
		id, access bool // accepted as admin by Verify and by VerifyAccess
	}{
		{"id token", token(map[string]any{"aud": "router"}), true, true},
		{"access token for an api", token(map[string]any{"aud": "api", "azp": "router"}), false, true},
		{"token of another app", token(map[string]any{"aud": "wiki", "azp": "wiki"}), false, false},
		{"no role", token(map[string]any{"aud": "router", "roles": []string{}}), false, false},
		{"expired", token(map[string]any{"aud": "router", "exp": time.Now().Add(-time.Hour).Unix()}), false, false},
		{"another issuer", token(map[string]any{"aud": "router", "iss": "https://evil.example.com"}), false, false},
		{"tampered", token(map[string]any{"aud": "router"}) + "AA", false, false},
	}
	for _, c := range cases {
		if _, admin, err := v.Verify(t.Context(), c.tok); (admin && err == nil) != c.id {
			t.Errorf("%s: Verify = %v %v", c.name, admin, err)
		}
		if _, admin, err := v.VerifyAccess(t.Context(), c.tok); (admin && err == nil) != c.access {
			t.Errorf("%s: VerifyAccess = %v %v", c.name, admin, err)
		}
	}
}
