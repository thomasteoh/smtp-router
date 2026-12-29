package smtprelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"testing"
	"time"
)

// start runs a relay with the given config and returns an open session.
func start(t *testing.T, cfg Config) (*Server, *session) {
	t.Helper()
	cfg.Addr, cfg.Auth = "127.0.0.1:0", testAuth{user: "app", pass: "secret"}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	s := New(cfg)
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = s.Serve(ctx) }()
	t.Cleanup(cancel)
	return s, open(t, s.Addr())
}

type session struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func open(t *testing.T, addr string) *session {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	s := &session{t, c, bufio.NewReader(c)}
	s.expect("220")
	return s
}

func (s *session) send(raw string) { _, _ = s.c.Write([]byte(raw)) }

// expect reads a whole reply and checks its code.
func (s *session) expect(code string) string {
	s.t.Helper()
	var all strings.Builder
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			s.t.Fatalf("waiting for %s: %v (got %q)", code, err, all.String())
		}
		all.WriteString(line)
		if len(line) > 3 && line[3] == ' ' {
			if !strings.HasPrefix(line, code) {
				s.t.Fatalf("reply = %q, want %s", line, code)
			}
			return all.String()
		}
	}
}

func (s *session) cmd(line, code string) string {
	s.t.Helper()
	s.send(line + "\r\n")
	return s.expect(code)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func (s *session) login() {
	s.t.Helper()
	s.cmd("EHLO test", "250")
	s.cmd("AUTH PLAIN "+b64("\x00app\x00secret"), "235")
}

func (s *session) envelope() {
	s.t.Helper()
	s.cmd("mail from:<a@example.com>", "250")
	s.cmd("rcpt to:<b@example.com>", "250")
	s.cmd("DATA", "354")
}

func TestOversizedMessageKeepsSessionInSync(t *testing.T) {
	d := &testDeliver{code: 250}
	_, s := start(t, Config{Deliver: d, MaxBytes: 1000})
	if r := s.cmd("EHLO test", "250"); !strings.Contains(r, "SIZE 1000") {
		t.Fatalf("EHLO = %q", r)
	}
	s.cmd("AUTH PLAIN "+b64("\x00app\x00secret"), "235")
	s.cmd("MAIL FROM:<a@example.com> SIZE=2000", "552")
	s.envelope()
	// The rest of the message must not be read as commands.
	s.send(strings.Repeat("RSET\r\n", 300) + ".\r\n")
	s.expect("552")
	s.cmd("NOOP", "250")
	if d.got.From != "" {
		t.Fatal("oversized message delivered")
	}
}

func TestBareLineFeedDoesNotEndMessage(t *testing.T) {
	d := &testDeliver{code: 250}
	_, s := start(t, Config{Deliver: d})
	s.login()
	s.envelope()
	s.send("Subject: x\r\n\r\none\n.\nMAIL FROM:<evil@example.com>\r\n.\n.\r\ntwo\r\n.\r\n")
	s.expect("250")
	s.cmd("NOOP", "250")
	if !strings.Contains(d.got.Body, "evil@example.com") || !strings.Contains(d.got.Body, "two") {
		t.Fatalf("body = %q", d.got.Body)
	}
}

func TestUnboundedLineIsRefused(t *testing.T) {
	_, s := start(t, Config{Deliver: &testDeliver{}})
	s.send(strings.Repeat("A", 70*1024))
	s.expect("500")
}

func TestAuthVariants(t *testing.T) {
	srv, s := start(t, Config{Deliver: &testDeliver{}})
	s.cmd("AUTH PLAIN", "334")
	s.cmd(b64("\x00app\x00secret"), "235")

	s = open(t, srv.Addr())
	s.cmd("AUTH LOGIN "+b64("app"), "334")
	s.cmd(b64("secret"), "235")

	s = open(t, srv.Addr())
	s.cmd("AUTH LOGIN", "334")
	s.cmd("*", "501")
	s.cmd("AUTH PLAIN "+b64("junk"), "501")
	s.cmd("AUTH CRAM-MD5", "504")
	for range maxAuthFailures - 1 {
		s.cmd("AUTH PLAIN "+b64("\x00app\x00wrong"), "535")
	}
	s.cmd("AUTH PLAIN "+b64("\x00app\x00wrong"), "421")
	if _, err := s.r.ReadByte(); err == nil {
		t.Fatal("connection still open")
	}
}

func TestReplyStaysOnOneLine(t *testing.T) {
	d := &testDeliver{code: 554, msg: "bad\r\n250 forged" + strings.Repeat("é", 1000)}
	_, s := start(t, Config{Deliver: d})
	s.login()
	s.envelope()
	s.send("x\r\n.\r\n")
	if r := s.expect("554"); len(r) > 512 {
		t.Fatalf("reply is %d bytes", len(r))
	}
	s.cmd("NOOP", "250")
}

func TestRecipientLimit(t *testing.T) {
	_, s := start(t, Config{Deliver: &testDeliver{}})
	s.login()
	s.cmd("MAIL FROM:<a@example.com>", "250")
	for range maxRecipients {
		s.cmd("RCPT TO:<b@example.com>", "250")
	}
	s.cmd("RCPT TO:<b@example.com>", "452")
}

func TestSTARTTLS(t *testing.T) {
	// httptest supplies a self-signed certificate for example.com.
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	d := &testDeliver{code: 250}
	srv, s := start(t, Config{Deliver: d, TLS: &tls.Config{Certificates: ts.TLS.Certificates}})

	if r := s.cmd("EHLO test", "250"); !strings.Contains(r, "STARTTLS") || strings.Contains(r, "AUTH") {
		t.Fatalf("EHLO before TLS = %q", r)
	}
	s.cmd("AUTH PLAIN "+b64("\x00app\x00secret"), "538")
	// Commands sent in the clear along with STARTTLS must be thrown away.
	s.send("STARTTLS\r\nMAIL FROM:<evil@example.com>\r\n")
	s.expect("501")

	c, err := smtp.Dial(srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// #nosec G402 -- the certificate is a throwaway test one.
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true, ServerName: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Auth(smtp.PlainAuth("", "app", "secret", "127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	if err := c.Mail("a@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("b@example.com"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("Subject: over tls\r\n\r\nhi\r\n"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if d.got.Subject != "over tls" {
		t.Fatalf("subject = %q", d.got.Subject)
	}
}

type slowDeliver struct{ started, release chan struct{} }

func (d slowDeliver) Deliver(ctx context.Context, _ string, _ RelayMessage) (int, string) {
	close(d.started)
	<-d.release
	if ctx.Err() != nil {
		return 451, "cancelled"
	}
	return 250, "ok"
}

func TestShutdownWaitsForDelivery(t *testing.T) {
	d := slowDeliver{make(chan struct{}), make(chan struct{})}
	srv, s := start(t, Config{Deliver: d})
	idle := open(t, srv.Addr())
	s.login()
	s.envelope()
	s.send("x\r\n.\r\n")
	<-d.started
	done := make(chan struct{})
	go func() { srv.Shutdown(context.Background()); close(done) }()
	if _, err := idle.r.ReadByte(); err == nil {
		t.Fatal("idle connection not closed")
	}
	select {
	case <-done:
		t.Fatal("shutdown did not wait for the delivery")
	case <-time.After(50 * time.Millisecond):
	}
	close(d.release)
	s.expect("250")
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not finish")
	}
}

func TestParseMessage(t *testing.T) {
	raw := strings.ReplaceAll(`From: "Example App" <A@example.com>
to: b@example.com
Bcc: secret@example.com
Reply-To: help@example.com
Subject: =?utf-8?q?Gr=C3=BC=C3=9Fe?= and a long
 folded line
Message-ID: <1@example.com>
Received: from internal-host
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=mix

--mix
Content-Type: multipart/related; boundary=rel

--rel
Content-Type: text/html; charset=iso-8859-1
Content-Transfer-Encoding: quoted-printable

<p>caf=E9 <img src=3D"cid:logo"></p>
--rel
Content-Type: image/png
Content-ID: <logo>
Content-Transfer-Encoding: base64

iVBO
Rw==
--rel--
--mix
Content-Type: text/plain; name="notes.txt"
Content-Disposition: attachment; filename="notes.txt"

attached text
--mix--
`, "\n", "\r\n")
	m := parseMessage("a@example.com", []string{"b@example.com", "secret@example.com"}, []byte(raw))
	if m.Subject != "Grüße and a long folded line" {
		t.Errorf("subject = %q", m.Subject)
	}
	if m.FromName != "Example App" {
		t.Errorf("from name = %q", m.FromName)
	}
	if !strings.Contains(m.HTML, "café") || m.Body != "" {
		t.Errorf("html = %q, body = %q", m.HTML, m.Body)
	}
	if len(m.Attachments) != 2 {
		t.Fatalf("attachments = %+v", m.Attachments)
	}
	if a := m.Attachments[0]; a.ContentID != "<logo>" || a.ContentB64 != "iVBORw==" {
		t.Errorf("inline image = %+v", a)
	}
	if a := m.Attachments[1]; a.Filename != "notes.txt" || a.ContentB64 != b64("attached text") {
		t.Errorf("attachment = %+v", a)
	}
	h := map[string]string{}
	for _, x := range m.Headers {
		h[x.Name] = x.Value
	}
	if h["To"] != "b@example.com" || h["Reply-To"] != "help@example.com" || h["Message-Id"] != "<1@example.com>" {
		t.Errorf("headers = %v", h)
	}
	for _, name := range []string{"Bcc", "Received", "From", "Content-Type"} {
		if _, ok := h[name]; ok {
			t.Errorf("%s header forwarded", name)
		}
	}
}

func TestParseMessageEdgeCases(t *testing.T) {
	m := parseMessage("a@example.com", []string{"b@example.com"}, []byte("just text, no headers\r\n"))
	if !strings.Contains(m.Body, "just text") {
		t.Errorf("body = %q", m.Body)
	}
	m = parseMessage("a@example.com", []string{"hidden@example.com"}, []byte("From: CEO <ceo@example.com>\r\nContent-Type: text/html\r\n\r\n<p>x</p>"))
	if m.HTML != "<p>x</p>" || m.Body != "" {
		t.Errorf("html = %q, body = %q", m.HTML, m.Body)
	}
	if m.FromName != "" {
		t.Errorf("display name of another address kept: %q", m.FromName)
	}
	if len(m.Headers) != 1 || m.Headers[0].Value != undisclosed {
		t.Errorf("headers = %v", m.Headers)
	}
}

func FuzzParseMessage(f *testing.F) {
	f.Add([]byte("Subject: x\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nhi\r\n--b--\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m := parseMessage("a@example.com", []string{"b@example.com"}, data)
		if strings.ContainsAny(m.Subject+m.FromName, "\r\n") {
			t.Fatalf("line break in header value: %q %q", m.Subject, m.FromName)
		}
	})
}
