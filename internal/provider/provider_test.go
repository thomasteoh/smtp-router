package provider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/thomasteoh/smtp-router/internal/config"
)

func mustRender(t *testing.T, m Message) *mail.Message {
	t.Helper()
	b, err := render(m, "router.example.com")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, line := range strings.Split(string(b), "\r\n") {
		if len(line) > 998 {
			t.Fatalf("line of %d characters", len(line))
		}
	}
	msg, err := mail.ReadMessage(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("parse rendered message: %v\n%s", err, b)
	}
	return msg
}

func TestRenderText(t *testing.T) {
	body := "Grüße\r\n" + strings.Repeat("x", 2000)
	m := mustRender(t, Message{From: "a@example.com", FromName: "Café", To: []string{"b@example.com", "c@example.com"}, Subject: "Grüße", Body: body})
	if got, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); got != "Grüße" {
		t.Errorf("subject = %q", got)
	}
	if a, err := mail.ParseAddress(m.Header.Get("From")); err != nil || a.Name != "Café" || a.Address != "a@example.com" {
		t.Errorf("from = %v %v", a, err)
	}
	if to, err := m.Header.AddressList("To"); err != nil || len(to) != 2 {
		t.Errorf("to = %v %v", to, err)
	}
	if id := m.Header.Get("Message-ID"); !strings.HasSuffix(id, "@router.example.com>") {
		t.Errorf("message id = %q", id)
	}
	if got, _ := io.ReadAll(quotedprintable.NewReader(m.Body)); string(got) != body {
		t.Errorf("body changed: %q", got)
	}
}

func TestRenderHTMLAndAttachments(t *testing.T) {
	data := bytes.Repeat([]byte{0, 1, 2, 255}, 100)
	m := mustRender(t, Message{
		From: "a@example.com", To: []string{"b@example.com"}, Subject: "s", Body: "plain", HTML: "<p>html</p>",
		Attachments: []Attachment{{Filename: "résumé.bin", ContentB64: base64.StdEncoding.EncodeToString(data)}},
	})
	mt, params, _ := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if mt != "multipart/mixed" {
		t.Fatalf("content type = %q", mt)
	}
	r := multipart.NewReader(m.Body, params["boundary"])
	body, err := r.NextPart()
	if err != nil || !strings.HasPrefix(body.Header.Get("Content-Type"), "multipart/alternative") {
		t.Fatalf("first part = %v %v", body, err)
	}
	att, err := r.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if att.FileName() != "résumé.bin" {
		t.Errorf("filename = %q", att.FileName())
	}
	if got, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, att)); !bytes.Equal(got, data) {
		t.Error("attachment content changed")
	}
}

func TestExplicitToHidesEnvelopeRecipients(t *testing.T) {
	b, err := render(Message{
		From: "a@example.com", To: []string{"b@example.com", "secret@example.com"},
		Headers: []Header{{"To", "b@example.com"}},
	}, "h")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("secret@example.com")) {
		t.Fatalf("bcc recipient exposed:\n%s", b)
	}
}

func TestHeaderInjectionRejected(t *testing.T) {
	const evil = "x\r\nBcc: evil@example.com"
	for name, m := range map[string]Message{
		"subject":      {Subject: evil},
		"from":         {From: evil},
		"from name":    {FromName: evil},
		"to":           {To: []string{evil}},
		"header":       {Headers: []Header{{"X-A", evil}}},
		"header name":  {Headers: []Header{{"X-A: b", "c"}}},
		"filename":     {Attachments: []Attachment{{Filename: evil}}},
		"content type": {Attachments: []Attachment{{ContentType: evil}}},
		"content id":   {Attachments: []Attachment{{ContentID: evil}}},
	} {
		if _, err := render(m, "h"); err == nil {
			t.Errorf("%s: injection accepted", name)
		}
	}
}

// smtpScript runs a server that answers each command by its verb and returns
// the port and the commands it received.
func smtpScript(t *testing.T, replies map[string]string) (int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 50)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		io.WriteString(c, "220 test\r\n")
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				close(got)
				return
			}
			line = strings.TrimSpace(line)
			verb, _, _ := strings.Cut(line, " ")
			if inData {
				if line != "." {
					continue
				}
				inData, verb = false, "."
			}
			got <- line
			reply, ok := replies[verb]
			if !ok {
				reply = map[string]string{"DATA": "354 go", "QUIT": "221 bye"}[verb]
				if reply == "" {
					reply = "250 ok"
				}
			}
			if reply == "hang" {
				continue
			}
			inData = verb == "DATA" && strings.HasPrefix(reply, "354")
			io.WriteString(c, reply+"\r\n")
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func smtpSend(t *testing.T, ctx context.Context, port int) error {
	t.Helper()
	s, err := New(config.Provider{Name: "p", Type: "smtp", Host: "127.0.0.1", Port: port}, "router.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return s.Deliver(ctx, Message{From: "a@example.com", To: []string{"Bob <b@example.com>"}, Subject: "s", Body: "b"})
}

func TestSMTPDeliver(t *testing.T) {
	port, got := smtpScript(t, nil)
	if err := smtpSend(t, t.Context(), port); err != nil {
		t.Fatal(err)
	}
	if l := <-got; l != "EHLO router.example.com" {
		t.Errorf("greeting = %q", l)
	}
	if l := <-got; !strings.HasPrefix(l, "MAIL FROM:<a@example.com>") {
		t.Errorf("mail = %q", l)
	}
	if l := <-got; l != "RCPT TO:<b@example.com>" {
		t.Errorf("rcpt = %q", l)
	}
}

func TestSMTPErrors(t *testing.T) {
	cases := []struct {
		name      string
		replies   map[string]string
		fails     bool
		permanent bool
	}{
		{"rejected recipient", map[string]string{"RCPT": "550 no such user"}, true, true},
		{"greylisted", map[string]string{"RCPT": "451 try later"}, true, false},
		{"rejected content", map[string]string{".": "554 spam"}, true, true},
		{"failure after acceptance is not an error", map[string]string{"QUIT": "500 oops"}, false, false},
	}
	for _, c := range cases {
		port, _ := smtpScript(t, c.replies)
		err := smtpSend(t, t.Context(), port)
		if (err != nil) != c.fails || IsPermanent(err) != c.permanent {
			t.Errorf("%s: err = %v, permanent = %v", c.name, err, IsPermanent(err))
		}
	}
}

func TestSMTPStalledUpstreamTimesOut(t *testing.T) {
	port, _ := smtpScript(t, map[string]string{"MAIL": "hang"})
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := smtpSend(t, ctx, port); err == nil {
		t.Fatal("expected a timeout")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %s", d)
	}
}

func TestAPIDeliver(t *testing.T) {
	var got map[string]any
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		got = nil
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(status)
		io.WriteString(w, strings.Repeat("e", 5000))
	}))
	defer srv.Close()
	s, _ := New(config.Provider{Name: "p", Type: "api", URL: srv.URL, Token: "tok"}, "")
	m := Message{From: "a@example.com", To: []string{"b@example.com"}, Subject: "s", Body: "b",
		Attachments: []Attachment{{Filename: "f", ContentType: "text/plain", ContentB64: "aGk="}}}
	if err := s.Deliver(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	if got["from"] != "a@example.com" || got["body"] != "b" || len(got["attachments"].([]any)) != 1 {
		t.Errorf("payload = %v", got)
	}
	for code, permanent := range map[int]bool{400: true, 401: false, 422: true, 429: false, 500: false} {
		status = code
		err := s.Deliver(t.Context(), m)
		if err == nil || IsPermanent(err) != permanent {
			t.Errorf("status %d: err = %v, permanent = %v", code, err != nil, IsPermanent(err))
		} else if len(err.Error()) > 600 {
			t.Errorf("status %d: error is %d bytes long", code, len(err.Error()))
		}
	}
}

func TestUnsupportedType(t *testing.T) {
	if _, err := New(config.Provider{Type: "pigeon"}, ""); err == nil {
		t.Fatal("expected an error")
	}
	if IsPermanent(errors.New("x")) {
		t.Fatal("plain errors are not permanent")
	}
}
