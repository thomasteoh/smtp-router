// Package smtprelay implements the SMTP listener for smtp-router, so that
// applications which only speak SMTP can send through the router.
//
// Clients authenticate with SMTP AUTH using the same credentials as the HTTP
// API: username = client name, password = the client's API key. Every message
// then goes through the same rules, quota, provider, audit and webhook
// pipeline as POST /send.
//
// The listener is fail-closed. It refuses MAIL FROM before AUTH, so it is never
// an open relay, and when a certificate is configured it refuses AUTH before
// STARTTLS, so keys are never sent in the clear.
package smtprelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thomasteoh/smtp-router/internal/provider"
)

const (
	maxLine         = 8192 // longest command line, including AUTH data
	maxRecipients   = 100  // RFC 5321 minimum a server must accept
	maxAuthFailures = 3
	maxConns        = 200
)

// Authenticator maps SMTP credentials to a client name.
type Authenticator interface {
	// Validate returns the client name for a valid username/password pair, or
	// "" when it is not valid.
	Validate(user, pass string) string
}

// Deliverer is the send pipeline, called once per received message.
type Deliverer interface {
	// Deliver sends a message on behalf of a client. It returns an SMTP
	// status code (e.g. 250, 451, 550) and a human-readable message.
	Deliver(ctx context.Context, client string, req RelayMessage) (int, string)
}

// RelayMessage is a parsed SMTP message handed to the deliverer.
type RelayMessage = provider.Message

// Config holds the listener configuration.
type Config struct {
	Addr     string // listen address, e.g. "0.0.0.0:2525"
	Hostname string // name in the banner and EHLO reply (default "localhost")
	Auth     Authenticator
	Deliver  Deliverer
	TLS      *tls.Config   // enables STARTTLS, and requires it before AUTH
	Timeout  time.Duration // idle timeout per command (default 5m)
	MaxBytes int64         // max message size in bytes (default 25 MiB)
}

// Server is the SMTP listener.
type Server struct {
	cfg Config
	ln  net.Listener

	mu      sync.Mutex
	closing bool
	conns   map[net.Conn]struct{}
	wg      sync.WaitGroup
}

// New builds an SMTP relay server.
func New(cfg Config) *Server {
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Minute
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = 25 << 20
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "localhost"
	}
	return &Server{cfg: cfg, conns: map[net.Conn]struct{}{}}
}

// Listen opens the listener. It returns an error if the address is invalid
// or already in use.
func (s *Server) Listen() error {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("smtp relay listen: %w", err)
	}
	s.ln = ln
	return nil
}

// Addr returns the listener address after Listen ("" before).
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Serve accepts connections until ctx is done or the listener is closed.
func (s *Server) Serve(ctx context.Context) error {
	if s.ln == nil {
		return fmt.Errorf("smtp relay: Listen not called")
	}
	stop := context.AfterFunc(ctx, func() { _ = s.ln.Close() })
	defer stop()
	for {
		c, err := s.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			// Usually out of file descriptors. Wait for some to be released
			// instead of taking the relay down.
			log.Printf("smtp relay accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !s.track(c) {
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = c.Write([]byte("421 Too many connections, try again later\r\n"))
			_ = c.Close()
			continue
		}
		go func() {
			defer s.untrack(c)
			// Shutdown must not cancel a delivery that has already started.
			newConn(s, c).serve(context.WithoutCancel(ctx))
		}()
	}
}

// Close stops accepting connections.
func (s *Server) Close() error {
	if s.ln == nil {
		return nil
	}
	return s.ln.Close()
}

// Shutdown stops accepting connections, ends idle ones, and waits for
// messages being delivered until ctx is done.
func (s *Server) Shutdown(ctx context.Context) {
	_ = s.Close()
	s.mu.Lock()
	s.closing = true
	for c := range s.conns {
		_ = c.SetReadDeadline(time.Now())
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || len(s.conns) >= maxConns {
		return false
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *Server) untrack(c net.Conn) {
	_ = c.Close()
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	s.wg.Done()
}

// extend gives the client another timeout period, unless shutting down.
func (s *Server) extend(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	_ = c.SetWriteDeadline(now.Add(s.cfg.Timeout))
	if !s.closing {
		_ = c.SetReadDeadline(now.Add(s.cfg.Timeout))
	}
}

// conn is one SMTP session.
type conn struct {
	srv    *Server
	raw    net.Conn // the TCP connection, which carries the deadlines
	rw     net.Conn // raw, or the TLS connection on top of it
	r      *bufio.Reader
	secure bool

	client       string // authenticated client name ("" = not authenticated)
	authFailures int
	from         string
	to           []string
}

func newConn(s *Server, c net.Conn) *conn {
	return &conn{srv: s, raw: c, rw: c, r: bufio.NewReaderSize(c, 64*1024)}
}

// errQuit ends the session without being a failure.
var errQuit = errors.New("quit")

func (c *conn) serve(ctx context.Context) {
	c.srv.extend(c.raw)
	if c.reply(220, c.srv.cfg.Hostname+" ESMTP") != nil {
		return
	}
	for {
		c.srv.extend(c.raw)
		line, err := readLine(c.r, maxLine)
		if err != nil {
			if errors.Is(err, errTooLong) {
				_ = c.reply(500, "Line too long")
			}
			return
		}
		verb, arg, _ := strings.Cut(strings.TrimSpace(line), " ")
		if verb == "" {
			continue
		}
		if c.command(ctx, strings.ToUpper(verb), strings.TrimSpace(arg)) != nil {
			return
		}
	}
}

// command handles one command. An error ends the session.
func (c *conn) command(ctx context.Context, verb, arg string) error {
	switch verb {
	case "EHLO":
		c.reset()
		return c.ehlo()
	case "HELO":
		c.reset()
		return c.reply(250, c.srv.cfg.Hostname)
	case "STARTTLS":
		return c.startTLS(ctx)
	case "AUTH":
		return c.auth(arg)
	case "MAIL":
		return c.mail(arg)
	case "RCPT":
		return c.rcpt(arg)
	case "DATA":
		return c.data(ctx)
	case "RSET":
		c.reset()
		return c.reply(250, "OK")
	case "NOOP":
		return c.reply(250, "OK")
	case "VRFY":
		return c.reply(252, "Cannot verify the user, but will accept the message")
	case "QUIT":
		_ = c.reply(221, "Bye")
		return errQuit
	}
	return c.reply(502, "Command not implemented")
}

func (c *conn) reset() { c.from, c.to = "", nil }

// tlsRequired reports whether the client still has to use STARTTLS.
func (c *conn) tlsRequired() bool { return c.srv.cfg.TLS != nil && !c.secure }

func (c *conn) ehlo() error {
	lines := []string{c.srv.cfg.Hostname, "PIPELINING", "8BITMIME", "SIZE " + strconv.FormatInt(c.srv.cfg.MaxBytes, 10)}
	if c.tlsRequired() {
		lines = append(lines, "STARTTLS")
	} else if c.client == "" {
		lines = append(lines, "AUTH PLAIN LOGIN")
	}
	var b strings.Builder
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		b.WriteString("250" + sep + l + "\r\n")
	}
	return c.write(b.String())
}

func (c *conn) startTLS(ctx context.Context) error {
	if c.srv.cfg.TLS == nil {
		return c.reply(502, "Command not implemented")
	}
	if c.secure {
		return c.reply(503, "TLS already active")
	}
	// Anything sent ahead of the handshake is unencrypted and could have been
	// injected on the wire, so it must not be read as if it came over TLS.
	if c.r.Buffered() > 0 {
		_ = c.reply(501, "No data allowed after STARTTLS")
		return errQuit
	}
	if err := c.reply(220, "Ready to start TLS"); err != nil {
		return err
	}
	tc := tls.Server(c.raw, c.srv.cfg.TLS)
	if err := tc.HandshakeContext(ctx); err != nil {
		return err
	}
	c.rw, c.r, c.secure = tc, bufio.NewReaderSize(tc, 64*1024), true
	c.client = ""
	c.reset()
	return nil
}

func (c *conn) auth(arg string) error {
	if c.tlsRequired() {
		return c.reply(538, "Encryption required, use STARTTLS first")
	}
	if c.client != "" {
		return c.reply(503, "Already authenticated")
	}
	mech, initial, _ := strings.Cut(arg, " ")
	var user, pass string
	switch strings.ToUpper(mech) {
	case "PLAIN":
		cred, ok, err := c.credential(initial, "")
		if err != nil || !ok {
			return err
		}
		// authorisation identity NUL username NUL password
		parts := strings.Split(cred, "\x00")
		if len(parts) != 3 {
			return c.reply(501, "Malformed credentials")
		}
		user, pass = parts[1], parts[2]
	case "LOGIN":
		var ok bool
		var err error
		if user, ok, err = c.credential(initial, "Username:"); err != nil || !ok {
			return err
		}
		if pass, ok, err = c.credential("", "Password:"); err != nil || !ok {
			return err
		}
	default:
		return c.reply(504, "Unrecognized authentication type")
	}
	if c.srv.cfg.Auth != nil {
		c.client = c.srv.cfg.Auth.Validate(user, pass)
	}
	if c.client == "" {
		c.authFailures++
		if c.authFailures >= maxAuthFailures {
			_ = c.reply(421, "Too many authentication failures")
			return errQuit
		}
		return c.reply(535, "Authentication failed")
	}
	return c.reply(235, "Authentication successful")
}

// credential decodes a base64 credential, prompting for it when the client did
// not send it with the command. ok is false when it was invalid and the client
// has been told so.
func (c *conn) credential(initial, prompt string) (cred string, ok bool, err error) {
	if initial == "" {
		if err := c.reply(334, base64.StdEncoding.EncodeToString([]byte(prompt))); err != nil {
			return "", false, err
		}
		if initial, err = readLine(c.r, maxLine); err != nil {
			return "", false, err
		}
	}
	switch initial {
	case "*":
		return "", false, c.reply(501, "Authentication cancelled")
	case "=": // an empty initial response
		return "", true, nil
	}
	dec, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(initial))
	if derr != nil {
		return "", false, c.reply(501, "Invalid base64")
	}
	return string(dec), true, nil
}

func (c *conn) mail(arg string) error {
	if c.client == "" {
		return c.reply(530, "Authentication required")
	}
	c.reset()
	from, params := parsePath(arg)
	if from == "" {
		return c.reply(501, "Syntax error in parameters")
	}
	for _, p := range params {
		if k, v, _ := strings.Cut(p, "="); strings.EqualFold(k, "SIZE") {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > c.srv.cfg.MaxBytes {
				return c.reply(552, "Message exceeds maximum size")
			}
		}
	}
	c.from = from
	return c.reply(250, "OK")
}

func (c *conn) rcpt(arg string) error {
	if c.from == "" {
		return c.reply(503, "Bad sequence")
	}
	to, _ := parsePath(arg)
	if to == "" {
		return c.reply(501, "Syntax error in parameters")
	}
	if len(c.to) >= maxRecipients {
		return c.reply(452, "Too many recipients")
	}
	c.to = append(c.to, to)
	return c.reply(250, "OK")
}

func (c *conn) data(ctx context.Context) error {
	if c.from == "" || len(c.to) == 0 {
		return c.reply(503, "Bad sequence")
	}
	if err := c.reply(354, "End data with <CR><LF>.<CR><LF>"); err != nil {
		return err
	}
	from, to := c.from, c.to
	c.reset()
	msg, err := readData(c.r, c.srv.cfg.MaxBytes)
	if errors.Is(err, errTooLarge) {
		return c.reply(552, "Message exceeds maximum size")
	}
	if err != nil {
		return err
	}
	code, text := c.srv.cfg.Deliver.Deliver(ctx, c.client, parseMessage(from, to, msg))
	c.srv.extend(c.raw)
	return c.reply(code, text)
}

// reply writes a single-line reply. The text may come from an upstream server,
// so control characters are replaced to keep the reply on one line.
func (c *conn) reply(code int, text string) error {
	text = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, text)
	if len(text) > 400 {
		text = strings.ToValidUTF8(text[:400], "")
	}
	return c.write(fmt.Sprintf("%d %s\r\n", code, text))
}

func (c *conn) write(s string) error {
	_, err := c.rw.Write([]byte(s))
	return err
}

// parsePath extracts the address and parameters from a MAIL FROM:/RCPT TO:
// argument. Angle brackets are optional.
func parsePath(arg string) (addr string, params []string) {
	a := strings.TrimSpace(arg)
	for _, prefix := range []string{"FROM:", "TO:"} {
		if len(a) >= len(prefix) && strings.EqualFold(a[:len(prefix)], prefix) {
			a = strings.TrimSpace(a[len(prefix):])
			break
		}
	}
	if rest, ok := strings.CutPrefix(a, "<"); ok {
		inner, tail, ok := strings.Cut(rest, ">")
		if !ok {
			return "", nil
		}
		// Drop an obsolete source route: <@relay:user@host>.
		if strings.HasPrefix(inner, "@") {
			_, inner, _ = strings.Cut(inner, ":")
		}
		addr, params = inner, strings.Fields(tail)
	} else if f := strings.Fields(a); len(f) > 0 {
		addr, params = f[0], f[1:]
	}
	if strings.ContainsAny(addr, " \t<>\r\n\x00") {
		return "", nil
	}
	return addr, params
}

var (
	errTooLong  = errors.New("line too long")
	errTooLarge = errors.New("message too large")
)

// readLine reads one line without its line ending. It never holds more than
// the buffer size in memory.
func readLine(r *bufio.Reader, max int) (string, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(line) > max {
		return "", errTooLong
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// readData reads message content up to the terminating "." line and undoes dot
// stuffing.
//
// Only CRLF "." CRLF ends the message. Accepting bare line feeds there would
// let content be read as SMTP commands ("SMTP smuggling"). For the same reason
// an oversized message is read to its end before it is refused, up to four
// times the limit, after which the connection is dropped.
func readData(r *bufio.Reader, max int64) ([]byte, error) {
	var buf bytes.Buffer
	var total int64
	lineStart := true // at the start of a line that followed CRLF
	var last byte     // last byte of the previous fragment
	for {
		frag, err := r.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
		if lineStart && string(frag) == ".\r\n" {
			break
		}
		crlf := bytes.HasSuffix(frag, []byte("\r\n")) || (string(frag) == "\n" && last == '\r')
		last = frag[len(frag)-1]
		if lineStart && frag[0] == '.' {
			frag = frag[1:]
		}
		lineStart = crlf
		total += int64(len(frag))
		if total > 4*max {
			return nil, errors.New("client kept sending past the size limit")
		}
		if total <= max {
			buf.Write(frag)
		}
	}
	if total > max {
		return nil, errTooLarge
	}
	return buf.Bytes(), nil
}
