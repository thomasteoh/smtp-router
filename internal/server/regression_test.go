package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomasteoh/smtp-router/internal/audit"
	"github.com/thomasteoh/smtp-router/internal/auth"
	"github.com/thomasteoh/smtp-router/internal/config"
	"github.com/thomasteoh/smtp-router/internal/provider"
	"github.com/thomasteoh/smtp-router/internal/queue"
)

// env is a server with one stubbed provider and one client.
type env struct {
	*Server
	t    *testing.T
	stub *stubSender
	key  string
}

func newEnv(t *testing.T) *env {
	s, stub, key := newTestServer(t, &config.Config{
		Providers: []config.Provider{{Name: "smtp", Type: "smtp", Host: "x"}},
		Accounts: map[string]config.Account{
			"billing@example.com": {From: "billing@example.com", Provider: "smtp"},
			"sales@example.com":   {From: "sales@example.com", Provider: "smtp"},
		},
		Allowlist: []string{"*@example.com"},
	})
	return &env{s, t, stub, key}
}

func (e *env) request(method, path, body string, headers ...string) (int, string) {
	e.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	e.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func (e *env) admin(method, path, body string, want int) string {
	e.t.Helper()
	code, out := e.request(method, path, body, "Authorization", "Bearer admin-secret")
	if code != want {
		e.t.Fatalf("%s %s = %d %s, want %d", method, path, code, out, want)
	}
	return out
}

func (e *env) send(from string, want int) string {
	e.t.Helper()
	code, out := e.request("POST", "/send", `{"from":"`+from+`","to":["x@example.org"],"subject":"s","body":"b"}`, "X-API-Key", e.key)
	if code != want {
		e.t.Fatalf("send from %s = %d %s, want %d", from, code, out, want)
	}
	return out
}

func (e *env) relay(from string) int {
	code, _ := e.Deliver(context.Background(), "billing", provider.Message{From: from, To: []string{"x@example.org"}})
	return code
}

func (e *env) bind(from ...string) {
	c := e.cfg.Clients["billing"]
	c.AllowedFrom = from
	e.cfg.Clients["billing"] = c
}

func TestSMTPHonoursFromBinding(t *testing.T) {
	e := newEnv(t)
	e.bind("billing@example.com")
	if code := e.relay("sales@example.com"); code != 550 {
		t.Errorf("unbound sender over SMTP = %d, want 550", code)
	}
	if code := e.relay("Billing@Example.com"); code != 250 {
		t.Errorf("bound sender over SMTP = %d, want 250", code)
	}
	e.send("sales@example.com", 403)
}

func TestDeletedClientIsRevokedAtOnce(t *testing.T) {
	e := newEnv(t)
	e.bind("billing@example.com")
	e.admin("DELETE", "/admin/clients/billing", "", 200)
	e.send("billing@example.com", 401)
	if e.Validate("billing", e.key) != "" {
		t.Error("deleted client can still log in over SMTP")
	}
	// A session that authenticated before the deletion must not send either.
	if code := e.relay("sales@example.com"); code != 550 {
		t.Errorf("open SMTP session of a deleted client = %d, want 550", code)
	}
}

func TestReaddingClientReplacesKey(t *testing.T) {
	e := newEnv(t)
	var res struct{ Key string }
	_ = json.Unmarshal([]byte(e.admin("POST", "/admin/clients", `{"name":"billing"}`, 200)), &res)
	e.send("billing@example.com", 401)
	e.key = res.Key
	e.send("billing@example.com", 200)
}

func TestRuleChangesApplyAtOnce(t *testing.T) {
	e := newEnv(t)
	e.send("sales@example.com", 200)
	e.admin("POST", "/admin/rules", `{"action":"deny","rule":"sales@example.com"}`, 200)
	e.send("sales@example.com", 403)
	e.admin("DELETE", "/admin/rules?action=deny&rule=sales%40example.com", "", 200)
	e.send("sales@example.com", 200)
	e.admin("DELETE", "/admin/rules?action=allow&rule=*%40example.com", "", 200)
	e.send("sales@example.com", 403)
}

func TestAuditRecordsProviderUsed(t *testing.T) {
	e := newEnv(t)
	e.prov["other"] = &stubSender{}
	e.request("POST", "/send", `{"from":"sales@example.com","to":["x@example.org"],"provider":"other"}`, "X-API-Key", e.key)
	rows, _ := e.audit.List(1)
	if len(rows) != 1 || rows[0].Provider != "other" {
		t.Fatalf("audit = %+v", rows)
	}
}

func TestProviderInUseCannotBeDeleted(t *testing.T) {
	e := newEnv(t)
	e.admin("DELETE", "/admin/providers/smtp", "", 409)
	e.admin("DELETE", "/admin/accounts/billing@example.com", "", 200)
	e.admin("DELETE", "/admin/accounts/Sales@example.com", "", 200)
	e.admin("DELETE", "/admin/providers/smtp", "", 200)
	// Everything is gone, and the router must still be able to start.
	if err := e.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAdminRejectsBadInput(t *testing.T) {
	e := newEnv(t)
	e.admin("POST", "/admin/accounts", `{"from":"a@example.com","provider":"nope"}`, 400)
	e.admin("POST", "/admin/accounts", `{"from":"a@example.com","allocation":[{"name":"nope"}]}`, 400)
	e.admin("POST", "/admin/accounts", `{"from":"nonsense","provider":"smtp"}`, 400)
	e.admin("POST", "/admin/providers", `{"type":"smtp","host":"h"}`, 400)
	e.admin("POST", "/admin/providers", `{"name":"p","type":"smtp"}`, 400)
	// Same name replaces rather than duplicates.
	e.admin("POST", "/admin/providers", `{"name":"smtp","type":"smtp","host":"new"}`, 200)
	if len(e.cfg.Providers) != 1 || e.cfg.Providers[0].Host != "new" {
		t.Fatalf("providers = %+v", e.cfg.Providers)
	}
}

func TestSaveFailureIsReported(t *testing.T) {
	e := newEnv(t)
	e.SetConfigPath(filepath.Join(t.TempDir(), "missing", "config.json"))
	if out := e.admin("POST", "/admin/rules", `{"action":"deny","rule":"x@example.com"}`, 500); !strings.Contains(out, "could not be saved") {
		t.Fatalf("response = %s", out)
	}
}

func TestSendValidation(t *testing.T) {
	e := newEnv(t)
	for name, body := range map[string]string{
		"send_at without queue": `{"from":"sales@example.com","to":["x@example.org"],"send_at":"2030-01-01T00:00:00Z"}`,
		"bad recipient":         `{"from":"sales@example.com","to":["not an address"]}`,
		"no recipient":          `{"from":"sales@example.com"}`,
		"bad attachment":        `{"from":"sales@example.com","to":["x@example.org"],"attachments":[{"content_b64":"%"}]}`,
	} {
		if code, out := e.request("POST", "/send", body, "X-API-Key", e.key); code != 400 {
			t.Errorf("%s = %d %s, want 400", name, code, out)
		}
	}
	if len(e.stub.msgs) != 0 {
		t.Error("an invalid request was sent")
	}
}

func TestSMTPReplyCodes(t *testing.T) {
	e := newEnv(t)
	e.stub.err = errors.New("connection refused")
	if code := e.relay("sales@example.com"); code != 451 {
		t.Errorf("temporary failure = %d, want 451", code)
	}
	e.stub.err = &provider.PermanentError{Err: errors.New("no such user")}
	if code := e.relay("sales@example.com"); code != 554 {
		t.Errorf("permanent failure = %d, want 554", code)
	}
}

func TestQueuedJobRechecksPermissions(t *testing.T) {
	e := newEnv(t)
	job := queue.Job{Client: "billing", From: "sales@example.com", To: []string{"x@example.org"}, Provider: "smtp"}
	if _, err := e.DeliverJob(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	e.admin("POST", "/admin/rules", `{"action":"deny","rule":"sales@example.com"}`, 200)
	if _, err := e.DeliverJob(t.Context(), job); !provider.IsPermanent(err) {
		t.Fatalf("err = %v, want a permanent error", err)
	}
	// Failures reach the audit log too.
	e.admin("DELETE", "/admin/rules?action=deny&rule=sales@example.com", "", 200)
	e.stub.err = errors.New("down")
	_, _ = e.DeliverJob(t.Context(), job)
	if n, _ := e.audit.Count(audit.StatusError); n != 1 {
		t.Fatalf("error rows = %d, want 1", n)
	}
}

func TestQueueFullAndPrivateListing(t *testing.T) {
	e := newEnv(t)
	st, err := queue.Open(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e.SetQueue(queue.NewPool(st, queue.Config{MaxSize: 1}, e.DeliverJob))
	code, out := e.request("POST", "/send", `{"from":"sales@example.com","to":["x@example.org"],"subject":"private-subject","body":"private-body"}`, "X-API-Key", e.key)
	if code != 202 {
		t.Fatalf("enqueue = %d %s", code, out)
	}
	e.send("sales@example.com", 503)
	list := e.admin("GET", "/admin/queue/jobs", "", 200)
	if strings.Contains(list, "private-") || !strings.Contains(list, `"from":"sales@example.com"`) {
		t.Fatalf("listing = %s", list)
	}
	e.admin("DELETE", "/admin/queue/jobs/abc", "", 400)
}

func TestPersistedClientKeyIsHashed(t *testing.T) {
	e := newEnv(t)
	path := filepath.Join(t.TempDir(), "config.json")
	e.SetConfigPath(path)
	var res struct{ Key string }
	_ = json.Unmarshal([]byte(e.admin("POST", "/admin/clients", `{"name":"new"}`, 200)), &res)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), res.Key) || !strings.Contains(string(b), auth.HashHex(res.Key)) {
		t.Fatal("config must hold the key's hash and not the key")
	}
}
