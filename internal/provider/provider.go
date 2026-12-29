// Package provider delivers a message to an upstream delivery provider. Two
// provider types are supported: SMTP (plain, STARTTLS or implicit TLS, with
// auth) and an HTTP API that accepts the message as JSON.
package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/thomasteoh/smtp-router/internal/config"
)

// maxDelivery bounds one delivery when the caller's context has no deadline.
const maxDelivery = 60 * time.Second

// Sender is the interface a delivery provider implements.
type Sender interface {
	// Deliver sends a message. It returns a non-nil error on failure; the
	// caller decides the send status (delivered vs error).
	Deliver(ctx context.Context, msg Message) error
}

// Message is the message to deliver.
type Message struct {
	From     string
	FromName string // optional display name
	// To is every envelope recipient. It is also the To header unless Headers
	// carries one, which is how Bcc recipients stay hidden.
	To          []string
	Subject     string
	Body        string
	HTML        string
	Headers     []Header
	Attachments []Attachment
}

// Header is an extra message header (e.g. Reply-To).
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Attachment is a MIME attachment. ContentB64 is the base64-encoded file
// content. A ContentID marks it as inline (an image used by the HTML body).
type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	ContentB64  string `json:"content_b64"`
	ContentID   string `json:"content_id,omitempty"`
}

// PermanentError marks a failure that retrying cannot fix, such as a rejected
// recipient.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// IsPermanent reports whether err is (or wraps) a PermanentError.
func IsPermanent(err error) bool {
	var p *PermanentError
	return errors.As(err, &p)
}

// New builds a Sender for a provider config. hostname is the name the router
// gives in EHLO and Message-ID.
func New(p config.Provider, hostname string) (Sender, error) {
	if hostname == "" {
		hostname = "localhost"
	}
	switch p.Type {
	case "smtp":
		return &smtpSender{p: p, hostname: hostname}, nil
	case "api":
		return &apiSender{p: p, client: &http.Client{Timeout: 30 * time.Second}}, nil
	default:
		return nil, fmt.Errorf("unsupported provider type %q", p.Type)
	}
}

// smtpSender delivers over SMTP using net/smtp, with optional TLS or STARTTLS.
type smtpSender struct {
	p        config.Provider
	hostname string
	tls      *tls.Config // overridden in tests
}

func (s *smtpSender) tlsConfig() *tls.Config {
	if s.tls != nil {
		return s.tls
	}
	return &tls.Config{ServerName: s.p.Host, MinVersion: tls.VersionTLS12}
}

func (s *smtpSender) Deliver(ctx context.Context, msg Message) error {
	data, err := render(msg, s.hostname)
	if err != nil {
		return &PermanentError{err}
	}
	port := s.p.Port
	if port == 0 {
		port = 587
		if s.p.TLS {
			port = 465
		}
	}
	addr := net.JoinHostPort(s.p.Host, strconv.Itoa(port))

	ctx, cancel := context.WithTimeout(ctx, maxDelivery)
	defer cancel()
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	var conn net.Conn
	if s.p.TLS {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: s.tlsConfig()}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}
	// net/smtp has no context support, so the deadline goes on the connection.
	// Without it a stalled upstream would hold a worker forever.
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	c, err := smtp.NewClient(conn, s.p.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client: %w", err)
	}
	defer c.Close()
	if err := c.Hello(s.hostname); err != nil {
		return fmt.Errorf("smtp hello: %w", err)
	}
	if s.p.StartTLS && !s.p.TLS {
		if err := c.StartTLS(s.tlsConfig()); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if s.p.Auth != "" {
		user, pass, _ := strings.Cut(s.p.Auth, ":")
		if err := c.Auth(smtp.PlainAuth("", user, pass, s.p.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := c.Mail(envelope(msg.From)); err != nil {
		return smtpErr("from", err)
	}
	for _, to := range msg.To {
		if err := c.Rcpt(envelope(to)); err != nil {
			return smtpErr("rcpt", err)
		}
	}
	dw, err := c.Data()
	if err != nil {
		return smtpErr("data", err)
	}
	if _, err := dw.Write(data); err != nil {
		_ = dw.Close()
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := dw.Close(); err != nil {
		return smtpErr("close", err)
	}
	// The upstream has accepted the message, so nothing after this point may
	// report failure: the caller would retry and send it twice.
	_ = c.Quit()
	return nil
}

// smtpErr wraps an error from the mail transaction. A 5xx reply is permanent.
func smtpErr(stage string, err error) error {
	wrapped := fmt.Errorf("smtp %s: %w", stage, err)
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 500 {
		return &PermanentError{wrapped}
	}
	return wrapped
}

// envelope reduces "Name <a@b>" to "a@b" for the SMTP envelope.
func envelope(addr string) string {
	if a, err := mail.ParseAddress(addr); err == nil {
		return a.Address
	}
	return addr
}

// apiSender delivers over a provider HTTP API.
type apiSender struct {
	p      config.Provider
	client *http.Client
}

// apiPayload is the JSON body posted to an API provider.
type apiPayload struct {
	From        string       `json:"from"`
	FromName    string       `json:"from_name,omitempty"`
	To          []string     `json:"to"`
	Subject     string       `json:"subject"`
	Body        string       `json:"body"`
	HTML        string       `json:"html"`
	Headers     []Header     `json:"headers,omitempty"`
	Attachments []Attachment `json:"attachments,omitempty"`
}

func (s *apiSender) Deliver(ctx context.Context, msg Message) error {
	if s.p.URL == "" {
		return fmt.Errorf("api provider %q has no url", s.p.Name)
	}
	if err := validate(msg); err != nil {
		return &PermanentError{err}
	}
	method := s.p.Method
	if method == "" {
		method = http.MethodPost
	}
	b, err := json.Marshal(apiPayload(msg))
	if err != nil {
		return fmt.Errorf("api encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.p.URL, bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("api request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if s.p.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.p.Token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("api send: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 300 {
		return nil
	}
	// The reply ends up in the audit log and in the caller's error, so keep
	// only the start of it.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	err = fmt.Errorf("api provider status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return &PermanentError{err}
	}
	return err
}
