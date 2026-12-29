package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// TestServeEndToEnd starts the whole router with a key made by the CLI, sends
// over HTTP and SMTP, restarts it, and checks the quota survived.
func TestServeEndToEnd(t *testing.T) {
	var got []map[string]any
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		got = append(got, m)
	}))
	defer upstream.Close()

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	db := filepath.Join(dir, "audit.db")
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `{
		"admin_token": "tok", "hostname": "router.example.com",
		"providers": [{"name": "api", "type": "api", "url": %q}],
		"accounts": {"app@example.com": {"from": "app@example.com", "provider": "api", "rate": {"day": 2}}},
		"allowlist": ["*@example.com"]}`, upstream.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Admin(&out, []string{"add-client", "-config", cfg, "-allowed-from", "app@example.com", "app"}); err != nil {
		t.Fatal(err)
	}
	_, key, ok := strings.Cut(strings.TrimSpace(out.String()), "key=")
	if !ok {
		t.Fatalf("output = %q", out.String())
	}
	if err := Admin(&out, []string{"add-client", "-config", cfg, "app"}); err == nil {
		t.Fatal("adding an existing client must fail")
	}

	run := func(fn func(httpURL, smtpAddr string)) {
		t.Helper()
		o := ServeOptions{ConfigPath: cfg, Addr: freeAddr(t), SMTPAddr: freeAddr(t), DBPath: db}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- serve(ctx, o) }()
		url := "http://" + o.Addr
		for i := 0; Health(io.Discard, url+"/readyz", "") != nil; i++ {
			if i > 100 {
				t.Fatal("router did not become ready")
			}
			time.Sleep(20 * time.Millisecond)
		}
		fn(url, o.SMTPAddr)
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("router did not stop")
		}
	}
	send := func(url string) int {
		t.Helper()
		req, _ := http.NewRequest("POST", url+"/send", strings.NewReader(`{"from":"app@example.com","to":["x@example.org"],"subject":"http","body":"b"}`))
		req.Header.Set("X-API-Key", key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	run(func(url, smtpAddr string) {
		if code := send(url); code != 200 {
			t.Fatalf("http send = %d", code)
		}
		err := smtp.SendMail(smtpAddr, smtp.PlainAuth("", "app", key, "127.0.0.1"), "app@example.com",
			[]string{"x@example.org"}, []byte("Subject: smtp\r\nTo: x@example.org\r\n\r\nhello\r\n"))
		if err != nil {
			t.Fatalf("smtp send: %v", err)
		}
	})
	if len(got) != 2 || got[0]["subject"] != "http" || got[1]["subject"] != "smtp" {
		t.Fatalf("upstream received %v", got)
	}
	run(func(url, _ string) {
		if code := send(url); code != 429 {
			t.Fatalf("send after restart = %d, want 429", code)
		}
	})

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"list-clients", "-config", cfg}, "app\n"},
		{[]string{"usage", "-db", db}, "delivered                2"},
		{[]string{"list-audit", "-db", db, "-n", "1"}, "rate_limited"},
	} {
		out.Reset()
		if err := Admin(&out, c.args); err != nil || !strings.Contains(out.String(), c.want) {
			t.Errorf("admin %v = %q %v, want %q", c.args, out.String(), err, c.want)
		}
	}
}

func TestAdminErrors(t *testing.T) {
	t.Setenv("SMTP_ROUTER_CONFIG", "")
	for _, args := range [][]string{nil, {"nope"}, {"add-client"}, {"add-client", "x"}} {
		if err := Admin(io.Discard, args); err == nil {
			t.Errorf("admin %v succeeded", args)
		}
	}
	if err := Health(io.Discard, "http://"+freeAddr(t)+"/readyz", ""); err == nil {
		t.Error("health check of a stopped router succeeded")
	}
}
