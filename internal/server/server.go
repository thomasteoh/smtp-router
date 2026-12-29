// Package server exposes the smtp-router HTTP API: the send endpoint and
// token/OIDC-gated admin endpoints, plus health/readiness and metrics.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thomasteoh/smtp-router/internal/audit"
	"github.com/thomasteoh/smtp-router/internal/auth"
	"github.com/thomasteoh/smtp-router/internal/config"
	"github.com/thomasteoh/smtp-router/internal/oidc"
	"github.com/thomasteoh/smtp-router/internal/portal"
	"github.com/thomasteoh/smtp-router/internal/provider"
	"github.com/thomasteoh/smtp-router/internal/queue"
	"github.com/thomasteoh/smtp-router/internal/ratelimit"
	"github.com/thomasteoh/smtp-router/internal/rules"
	"github.com/thomasteoh/smtp-router/internal/smtprelay"
	"github.com/thomasteoh/smtp-router/internal/webhook"
)

// Server is the HTTP API server.
type Server struct {
	cfg     *config.Config
	cfgPath string
	auth    *auth.Auth
	audit   *audit.Store
	limit   *ratelimit.Limiter
	rules   *rules.Rules
	hook    *webhook.Dispatcher
	oidc    *oidc.Verifier
	portal  *portal.Portal

	// mu guards the mutable provider map and config slices, which admin
	// endpoints mutate while handleSend reads them.
	mu   sync.RWMutex
	prov map[string]provider.Sender
	// alloc maps a from address to its weighted round-robin selector.
	alloc map[string]*allocator

	// queue is the optional async send pool (nil when disabled).
	queue *queue.Pool

	// counters for /metrics.
	reqs      atomic.Int64
	delivered atomic.Int64
	rateLimit atomic.Int64
	denied    atomic.Int64
	errors    atomic.Int64
	queued    atomic.Int64
}

// New builds a Server. It wires providers from the config.
func New(cfg *config.Config, au *auth.Auth, ad *audit.Store, lim *ratelimit.Limiter, rl *rules.Rules, hk *webhook.Dispatcher, ov *oidc.Verifier) (*Server, error) {
	cfg.Normalize()
	prov := make(map[string]provider.Sender)
	for _, p := range cfg.Providers {
		s, err := provider.New(p, cfg.Hostname)
		if err != nil {
			return nil, fmt.Errorf("provider %q: %w", p.Name, err)
		}
		prov[p.Name] = s
	}
	// Build per-account weighted round-robin allocators from Allocation lists.
	alloc := make(map[string]*allocator)
	for from, a := range cfg.Accounts {
		if len(a.Allocation) > 0 {
			alloc[from] = accountAllocator(a)
		}
	}
	return &Server{cfg: cfg, auth: au, audit: ad, limit: lim, rules: rl, hook: hk, oidc: ov, prov: prov, alloc: alloc}, nil
}

// accountAllocator builds the provider selector for an account.
func accountAllocator(a config.Account) *allocator {
	choices := make([]providerChoice, 0, len(a.Allocation))
	for _, e := range a.Allocation {
		choices = append(choices, providerChoice{name: e.Name, weight: e.Weight})
	}
	return newAllocator(choices)
}

// SetQueue attaches an async send pool to the server. When set and enabled,
// POST /send enqueues instead of delivering synchronously.
func (s *Server) SetQueue(q *queue.Pool) {
	s.queue = q
}

// SetConfigPath records the config file path so admin mutations can persist.
func (s *Server) SetConfigPath(p string) { s.cfgPath = p }

// SetPortal attaches the admin web portal to the server's handler.
func (s *Server) SetPortal(p *portal.Portal) { s.portal = p }

// Handler returns the http.Handler for the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /send", s.handleSend)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /metrics", s.handleMetrics)

	// Queue admin endpoints. They answer 501 when the queue is disabled.
	mux.HandleFunc("GET /admin/queue", s.gateAdmin(s.adminQueueStats))
	mux.HandleFunc("GET /admin/queue/jobs", s.gateAdmin(s.adminQueueJobs))
	mux.HandleFunc("DELETE /admin/queue/jobs/{id}", s.gateAdmin(s.adminQueueCancel))

	// Admin endpoints (token/OIDC-gated).
	mux.HandleFunc("POST /admin/providers", s.gateAdmin(s.adminAddProvider))
	mux.HandleFunc("GET /admin/providers", s.gateAdmin(s.adminListProviders))
	mux.HandleFunc("DELETE /admin/providers/{name}", s.gateAdmin(s.adminDeleteProvider))
	mux.HandleFunc("POST /admin/providers/{name}/test", s.gateAdmin(s.adminTestProvider))
	mux.HandleFunc("POST /admin/accounts", s.gateAdmin(s.adminAddAccount))
	mux.HandleFunc("GET /admin/accounts", s.gateAdmin(s.adminListAccounts))
	mux.HandleFunc("DELETE /admin/accounts/{from}", s.gateAdmin(s.adminDeleteAccount))
	mux.HandleFunc("POST /admin/clients", s.gateAdmin(s.adminAddClient))
	mux.HandleFunc("GET /admin/clients", s.gateAdmin(s.adminListClients))
	mux.HandleFunc("DELETE /admin/clients/{name}", s.gateAdmin(s.adminDeleteClient))
	mux.HandleFunc("POST /admin/rules", s.gateAdmin(s.adminAddRule))
	mux.HandleFunc("GET /admin/rules", s.gateAdmin(s.adminListRules))
	mux.HandleFunc("DELETE /admin/rules", s.gateAdmin(s.adminDeleteRule))
	mux.HandleFunc("GET /admin/audit", s.gateAdmin(s.adminListAudit))
	mux.HandleFunc("GET /admin/usage", s.gateAdmin(s.adminUsage))

	// Admin web portal (OIDC Connect login flow + HTML console). Mounted only
	// when a portal is attached.
	if s.portal != nil {
		s.portal.Register(mux)
	}
	return mux
}

// SendRequest is the JSON body for POST /send.
type SendRequest struct {
	RequestID   string   `json:"request_id"`
	From        string   `json:"from"`
	To          []string `json:"to"`
	Subject     string   `json:"subject"`
	Body        string   `json:"body"`
	HTML        string   `json:"html"`
	Attachments []Attach `json:"attachments,omitempty"`
	Provider    string   `json:"provider"`
	Priority    int      `json:"priority,omitempty"` // queue priority (0 = default)
	SendAt      string   `json:"send_at,omitempty"`  // RFC3339 schedule (queue only)
}

// SendResult is the response for POST /send.
type SendResult struct {
	Status    string `json:"status"` // delivered | rate_limited | denied | error | accepted
	RequestID string `json:"request_id,omitempty"`
	Provider  string `json:"provider,omitempty"`
	Error     string `json:"error,omitempty"`
	JobID     int64  `json:"job_id,omitempty"` // queue job id (async only)
}

// Attach is an attachment entry.
type Attach = provider.Attachment

// maxSendBody fits the relay's 25 MiB message limit once base64-encoded.
const maxSendBody = 35 << 20

// checkRequest validates the shape of a send request.
func checkRequest(req SendRequest) error {
	if req.From == "" || len(req.To) == 0 {
		return errors.New("from and to required")
	}
	// CR/LF in a header value would allow header injection, such as adding a
	// Bcc through the subject.
	for _, v := range append([]string{req.From, req.Subject, req.RequestID}, req.To...) {
		if strings.ContainsAny(v, "\r\n") {
			return errors.New("value contains CR/LF")
		}
	}
	for _, v := range req.To {
		if _, err := mail.ParseAddress(v); err != nil {
			return fmt.Errorf("invalid recipient %q", v)
		}
	}
	for _, a := range req.Attachments {
		if err := provider.ValidateAttachment(a); err != nil {
			return err
		}
	}
	return nil
}

// handleSend processes a send request.
func (s *Server) handleSend(w http.ResponseWriter, r *http.Request) {
	s.reqs.Add(1)
	client := s.auth.Validate(r.Header.Get("X-API-Key"))
	if client == "" {
		s.denied.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req SendRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSendBody)).Decode(&req); err != nil {
		code := http.StatusBadRequest
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			code = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "bad request: "+err.Error(), code)
		return
	}
	if err := checkRequest(req); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.RequestID == "" {
		req.RequestID = randID()
	}
	if s.queue != nil {
		s.enqueue(w, client, req)
		return
	}
	// Sending now what the caller asked to send later would be worse than
	// refusing.
	if req.SendAt != "" {
		http.Error(w, "bad request: send_at needs the queue to be enabled", http.StatusBadRequest)
		return
	}
	writeOutcome(w, req, s.deliver(r.Context(), client, req))
}

// enqueue accepts a send for later delivery. Quotas are applied when a worker
// delivers it, so a burst is delayed rather than refused.
func (s *Server) enqueue(w http.ResponseWriter, client string, req SendRequest) {
	job := queue.Job{
		RequestID:   req.RequestID,
		Client:      client,
		From:        req.From,
		To:          req.To,
		Subject:     req.Subject,
		Body:        req.Body,
		HTML:        req.HTML,
		Priority:    max(req.Priority, 0),
		Attachments: req.Attachments,
	}
	if req.SendAt != "" {
		t, err := time.Parse(time.RFC3339, req.SendAt)
		if err != nil {
			http.Error(w, "bad request: send_at "+err.Error(), http.StatusBadRequest)
			return
		}
		job.SendAt = t
	}
	acc, err := s.authorise(client, req.From)
	if err != nil {
		writeOutcome(w, req, s.deny(client, req.From, req.RequestID, err))
		return
	}
	// The provider is chosen now and stored on the job, so retries use the
	// same one and the allocation counts each message once.
	name, sender := s.resolveProvider(acc, req.From, req.Provider)
	if sender == nil {
		http.Error(w, "unknown provider", http.StatusBadRequest)
		return
	}
	job.Provider = name
	id, err := s.queue.Enqueue(job)
	if err != nil {
		s.errors.Add(1)
		code := http.StatusInternalServerError
		if errors.Is(err, queue.ErrFull) {
			code = http.StatusServiceUnavailable
		}
		http.Error(w, "enqueue: "+err.Error(), code)
		return
	}
	s.queued.Add(1)
	writeJSON(w, http.StatusAccepted, SendResult{Status: "accepted", RequestID: req.RequestID, Provider: name, JobID: id})
}

// outcome is the result of a send.
type outcome struct {
	status   string // an audit.Status* value
	provider string
	err      error
	code     int // HTTP status
}

func writeOutcome(w http.ResponseWriter, req SendRequest, o outcome) {
	res := SendResult{Status: o.status, RequestID: req.RequestID, Provider: o.provider}
	if o.err != nil {
		res.Error = o.err.Error()
	}
	writeJSON(w, o.code, res)
}

// authorise decides whether a client may send from an address: the client
// must exist and be bound to the address, the sender rules must allow it, and
// an account must be configured for it. Every send goes through here, whether
// it arrives over HTTP or SMTP.
func (s *Server) authorise(client, from string) (config.Account, error) {
	s.mu.RLock()
	c, known := s.cfg.Clients[client]
	acc, hasAccount := s.cfg.LookupAccount(from)
	s.mu.RUnlock()
	// A client deleted since it authenticated must not lose its binding and
	// become unrestricted.
	if !known {
		return acc, errors.New("unknown client")
	}
	if len(c.AllowedFrom) > 0 && !slices.ContainsFunc(c.AllowedFrom, func(f string) bool { return strings.EqualFold(f, from) }) {
		return acc, errors.New("client not bound to from address")
	}
	if err := s.rules.Check(from); err != nil {
		return acc, err
	}
	if !hasAccount {
		return acc, errors.New("account not configured")
	}
	return acc, nil
}

// deny records a refused send.
func (s *Server) deny(client, from, requestID string, reason error) outcome {
	s.denied.Add(1)
	s.record(client, from, "", audit.StatusDenied, reason.Error(), requestID)
	s.hook.Fire(webhook.EventDenied, map[string]any{
		"client": client, "from": from, "request_id": requestID, "error": reason.Error(),
	})
	return outcome{status: audit.StatusDenied, err: reason, code: http.StatusForbidden}
}

// allow applies the account's quota, or the default when it has none.
func (s *Server) allow(acc config.Account, from string) bool {
	rate := acc.Rate
	if rate.Day == 0 && rate.Month == 0 {
		rate = s.cfg.DefaultRate
	}
	return s.limit.Allow(from, rate.Day, rate.Month)
}

// DeliverJob delivers a queued job. Permissions and quotas are checked again
// at delivery time, so a rule added after the job was accepted still applies.
// It returns a queue.RateLimitedError when the quota is used up (the pool
// waits without counting an attempt), and any other error on failure. The
// provider name is returned on success.
func (s *Server) DeliverJob(ctx context.Context, job queue.Job) (string, error) {
	acc, err := s.authorise(job.Client, job.From)
	if err != nil {
		s.deny(job.Client, job.From, job.RequestID, err)
		return "", &provider.PermanentError{Err: err}
	}
	name, sender := s.resolveProvider(acc, job.From, job.Provider)
	if sender == nil {
		return "", fmt.Errorf("provider %q not found", job.Provider)
	}
	if !s.allow(acc, job.From) {
		return "", &queue.RateLimitedError{RetryAfter: 15 * time.Minute}
	}
	msg := provider.Message{
		From: job.From, To: job.To, Subject: job.Subject,
		Body: job.Body, HTML: job.HTML, Attachments: job.Attachments,
	}
	return name, s.attempt(ctx, job.Client, job.RequestID, name, sender, msg, job.LastAttempt)
}

// attempt hands a message to a provider and records the result. final is
// false when a failure will be retried, in which case the error webhook waits.
func (s *Server) attempt(ctx context.Context, client, requestID, name string, sender provider.Sender, msg provider.Message, final bool) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	event := map[string]any{"client": client, "from": msg.From, "provider": name, "request_id": requestID}
	err := sender.Deliver(ctx, msg)
	if err != nil {
		s.errors.Add(1)
		s.record(client, msg.From, name, audit.StatusError, err.Error(), requestID)
		s.recordProvider(name, err)
		if final || provider.IsPermanent(err) {
			event["error"] = err.Error()
			s.hook.Fire(webhook.EventError, event)
		}
		return err
	}
	s.delivered.Add(1)
	s.record(client, msg.From, name, audit.StatusDelivered, "", requestID)
	s.recordProvider(name, nil)
	s.hook.Fire(webhook.EventDelivered, event)
	return nil
}

// Validate validates an SMTP AUTH user/pass pair against the client
// store. It satisfies smtprelay.Authenticator: username = client name,
// password = the client's raw API key. Returns the client name or "".
func (s *Server) Validate(user, pass string) string {
	return s.auth.ValidateUserPass(user, pass)
}

// Deliver sends a message received over SMTP for an authenticated client. It
// satisfies smtprelay.Deliverer. The sending application is waiting on the
// connection, so this path never uses the queue.
func (s *Server) Deliver(ctx context.Context, client string, msg smtprelay.RelayMessage) (int, string) {
	s.reqs.Add(1)
	o := s.send(ctx, client, "smtp-"+randID(), "", msg)
	switch {
	case o.status == audit.StatusDelivered:
		return 250, "Message accepted for delivery"
	case o.status == audit.StatusDenied:
		return 550, o.err.Error()
	case o.status == audit.StatusRateLimited:
		return 451, "Temporarily rate limited"
	case provider.IsPermanent(o.err):
		return 554, o.err.Error()
	default:
		return 451, o.err.Error()
	}
}

// deliver sends an HTTP request's message synchronously.
func (s *Server) deliver(ctx context.Context, client string, req SendRequest) outcome {
	return s.send(ctx, client, req.RequestID, req.Provider, provider.Message{
		From: req.From, To: req.To, Subject: req.Subject,
		Body: req.Body, HTML: req.HTML, Attachments: req.Attachments,
	})
}

// send is the synchronous pipeline shared by HTTP and SMTP: authorise, choose
// a provider, apply the quota, deliver, record.
func (s *Server) send(ctx context.Context, client, requestID, override string, msg provider.Message) outcome {
	acc, err := s.authorise(client, msg.From)
	if err != nil {
		return s.deny(client, msg.From, requestID, err)
	}
	name, sender := s.resolveProvider(acc, msg.From, override)
	if sender == nil {
		s.errors.Add(1)
		return outcome{status: audit.StatusError, provider: name, err: errors.New("unknown provider"), code: http.StatusBadRequest}
	}
	if !s.allow(acc, msg.From) {
		s.rateLimit.Add(1)
		s.record(client, msg.From, name, audit.StatusRateLimited, "", requestID)
		s.hook.Fire(webhook.EventRateLimited, map[string]any{
			"client": client, "from": msg.From, "provider": name, "request_id": requestID,
		})
		return outcome{status: audit.StatusRateLimited, provider: name, err: errors.New("rate limited"), code: http.StatusTooManyRequests}
	}
	if err := s.attempt(ctx, client, requestID, name, sender, msg, true); err != nil {
		return outcome{status: audit.StatusError, provider: name, err: err, code: http.StatusInternalServerError}
	}
	return outcome{status: audit.StatusDelivered, provider: name, code: http.StatusOK}
}

// resolveProvider picks the provider for a send: a per-request override, else
// the account's weighted allocation, else its single provider. The sender is
// nil when none resolves.
func (s *Server) resolveProvider(acc config.Account, from, override string) (string, provider.Sender) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if override != "" {
		return override, s.prov[override]
	}
	if al := s.alloc[strings.ToLower(from)]; al != nil {
		if name, err := al.pick(); err == nil && s.prov[name] != nil {
			return name, s.prov[name]
		}
	}
	return acc.Provider, s.prov[acc.Provider]
}

// record writes an audit row for a send.
func (s *Server) record(client, from, prov, status, errMsg, requestID string) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(client, from, prov, status, errMsg, requestID); err != nil {
		log.Printf("audit: %v", err)
	}
}

// recordProvider stores a provider's latest delivery result.
func (s *Server) recordProvider(name string, err error) {
	if s.audit == nil {
		return
	}
	status, msg := audit.StatusDelivered, ""
	if err != nil {
		status, msg = audit.StatusError, err.Error()
	}
	if err := s.audit.RecordProviderStatus(name, status, msg); err != nil {
		log.Printf("record provider status: %v", err)
	}
}

// handleHealth returns 200 when the server is up.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ok")
}

// handleReady returns 200 only when the audit store is reachable.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.audit == nil {
		http.Error(w, "audit store unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, err := s.audit.Count(""); err != nil {
		http.Error(w, "audit store unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ready")
}

// handleMetrics exposes simple counters as Prometheus-style text.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# TYPE smtp_router_requests_total counter\nsmtp_router_requests_total %d\n", s.reqs.Load())
	fmt.Fprintf(w, "# TYPE smtp_router_delivered_total counter\nsmtp_router_delivered_total %d\n", s.delivered.Load())
	fmt.Fprintf(w, "# TYPE smtp_router_rate_limited_total counter\nsmtp_router_rate_limited_total %d\n", s.rateLimit.Load())
	fmt.Fprintf(w, "# TYPE smtp_router_denied_total counter\nsmtp_router_denied_total %d\n", s.denied.Load())
	fmt.Fprintf(w, "# TYPE smtp_router_errors_total counter\nsmtp_router_errors_total %d\n", s.errors.Load())
	fmt.Fprintf(w, "# TYPE smtp_router_queued_total counter\nsmtp_router_queued_total %d\n", s.queued.Load())
}

// adminQueueStats reports queue depth and aggregate counters.
func (s *Server) adminQueueStats(w http.ResponseWriter, r *http.Request) {
	if s.queue == nil {
		http.Error(w, "queue disabled", http.StatusNotImplemented)
		return
	}
	st, err := s.queue.Stats()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// adminQueueJobs lists recent queue jobs, optionally filtered by status.
func (s *Server) adminQueueJobs(w http.ResponseWriter, r *http.Request) {
	if s.queue == nil {
		http.Error(w, "queue disabled", http.StatusNotImplemented)
		return
	}
	jobs, err := s.queue.List(limitParam(r, 50, 500), r.URL.Query().Get("status"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, jobs)
}

// adminQueueCancel cancels a queued job by id. Returns 404 if the job is not
// cancellable (e.g. it is already running).
func (s *Server) adminQueueCancel(w http.ResponseWriter, r *http.Request) {
	if s.queue == nil {
		http.Error(w, "queue disabled", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad job id", http.StatusBadRequest)
		return
	}
	ok, err := s.queue.Cancel(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "job not cancellable", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

// limitParam reads the ?n= row limit. Missing or out-of-range values get def.
func limitParam(r *http.Request, def, most int) int {
	n, err := strconv.Atoi(r.URL.Query().Get("n"))
	if err != nil || n < 1 || n > most {
		return def
	}
	return n
}

// gateAdmin wraps an admin handler. A request gets in with the admin token, a
// console session, or a token from the OIDC provider carrying the admin role.
// It fails closed: with none of them configured, access is refused.
func (s *Server) gateAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAdmin(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) isAdmin(r *http.Request) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return s.portal != nil && s.portal.Authorized(r)
	}
	if s.cfg.AdminToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.AdminToken)) == 1 {
		return true
	}
	if s.oidc == nil || s.cfg.OIDC == nil {
		return false
	}
	// ID tokens also pass this check: their audience is always the client.
	_, admin, err := s.oidc.VerifyAccess(r.Context(), tok)
	if err != nil {
		log.Printf("admin token refused: %v", err)
	}
	return err == nil && admin
}

// adminAddProvider adds a provider (admin). It accepts a provider JSON body
// and persists the change to the config file.
func (s *Server) adminAddProvider(w http.ResponseWriter, r *http.Request) {
	var p config.Provider
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&p); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := p.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sender, err := provider.New(p, s.cfg.Hostname)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	// Adding a provider under an existing name replaces it.
	if old := s.cfg.ProviderNamed(p.Name); old != nil {
		*old = p
	} else {
		s.cfg.Providers = append(s.cfg.Providers, p)
	}
	s.prov[p.Name] = sender
	s.mu.Unlock()
	if !s.persistConfig(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "provider": p.Name})
}

// adminAddAccount adds a sending account (admin) and persists the change.
func (s *Server) adminAddAccount(w http.ResponseWriter, r *http.Request) {
	var a config.Account
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&a); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Either a single Provider or a weighted Allocation must be present.
	if a.From == "" || (a.Provider == "" && len(a.Allocation) == 0) {
		http.Error(w, "from and provider (or allocation) required", http.StatusBadRequest)
		return
	}
	if _, err := mail.ParseAddress(a.From); err != nil {
		http.Error(w, "from is not a valid address", http.StatusBadRequest)
		return
	}
	a.From = strings.ToLower(a.From)
	s.mu.Lock()
	// An unknown name here would also stop the router from starting again.
	for _, name := range accountProviders(a) {
		if s.cfg.ProviderNamed(name) == nil {
			s.mu.Unlock()
			http.Error(w, fmt.Sprintf("unknown provider %q", name), http.StatusBadRequest)
			return
		}
	}
	if s.cfg.Accounts == nil {
		s.cfg.Accounts = make(map[string]config.Account)
	}
	s.cfg.Accounts[a.From] = a
	// Rebuild the allocator for this account from its Allocation list.
	if len(a.Allocation) > 0 {
		if s.alloc == nil {
			s.alloc = make(map[string]*allocator)
		}
		s.alloc[a.From] = accountAllocator(a)
	} else {
		delete(s.alloc, a.From)
	}
	s.mu.Unlock()
	if !s.persistConfig(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "account": a.From})
}

// accountProviders lists every provider an account can use.
func accountProviders(a config.Account) []string {
	var out []string
	if a.Provider != "" {
		out = append(out, a.Provider)
	}
	for _, e := range a.Allocation {
		out = append(out, e.Name)
	}
	return out
}

// adminAddClient generates an API key for a client (admin). The raw key is
// returned once; only its hash is stored. Adding a client that already exists
// replaces its key.
func (s *Server) adminAddClient(w http.ResponseWriter, r *http.Request) {
	var c config.Client
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&c); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if c.Name == "" {
		http.Error(w, "name required", http.StatusBadRequest)
		return
	}
	raw, err := s.auth.Generate(c.Name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	if s.cfg.Clients == nil {
		s.cfg.Clients = make(map[string]config.Client)
	}
	s.cfg.Clients[c.Name] = config.Client{Name: c.Name, Key: auth.HashHex(raw), Note: c.Note, AllowedFrom: c.AllowedFrom}
	s.mu.Unlock()
	if !s.persistConfig(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "client": c.Name, "key": raw})
}

// adminAddRule adds an allowlist or denylist entry (admin) and persists it.
func (s *Server) adminAddRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // "allow" or "deny"
		Rule   string `json:"rule"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	req.Rule = strings.TrimSpace(req.Rule)
	if req.Rule == "" || (req.Action != "allow" && req.Action != "deny") {
		http.Error(w, "action (allow|deny) and rule required", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	switch req.Action {
	case "allow":
		s.cfg.Allowlist = append(s.cfg.Allowlist, req.Rule)
	case "deny":
		s.cfg.Denylist = append(s.cfg.Denylist, req.Rule)
	}
	s.rules.Set(s.cfg.Allowlist, s.cfg.Denylist)
	s.mu.Unlock()
	if !s.persistConfig(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": req.Action, "rule": req.Rule})
}

// adminListProviders lists the configured providers (admin), merged with the
// latest recorded delivery/test outcome (status, last_used, last_error) from
// the audit store.
func (s *Server) adminListProviders(w http.ResponseWriter, r *http.Request) {
	var statuses map[string]audit.ProviderStatus
	if s.audit != nil {
		if st, err := s.audit.ProviderStatuses(); err != nil {
			log.Printf("provider status: %v", err)
		} else {
			statuses = st
		}
	}
	s.mu.RLock()
	out := make([]map[string]any, 0, len(s.cfg.Providers))
	for _, p := range s.cfg.Providers {
		status := ""
		lastUsed := ""
		lastErr := ""
		if st, ok := statuses[p.Name]; ok {
			status = st.Status
			lastUsed = st.LastUsed
			lastErr = st.LastError
		}
		out = append(out, map[string]any{
			"name": p.Name, "type": p.Type, "host": p.Host, "port": p.Port,
			"url": p.URL, "method": p.Method, "tls": p.TLS, "starttls": p.StartTLS,
			"status": status, "last_used": lastUsed, "last_error": lastErr,
		})
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, out)
}

// adminDeleteProvider removes a provider by name (admin) and persists.
func (s *Server) adminDeleteProvider(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.mu.Lock()
	for from, a := range s.cfg.Accounts {
		if slices.Contains(accountProviders(a), name) {
			s.mu.Unlock()
			http.Error(w, fmt.Sprintf("provider is used by account %q", from), http.StatusConflict)
			return
		}
	}
	for i := range s.cfg.Providers {
		if s.cfg.Providers[i].Name == name {
			s.cfg.Providers = append(s.cfg.Providers[:i], s.cfg.Providers[i+1:]...)
			delete(s.prov, name)
			s.mu.Unlock()
			if !s.persistConfig(w) {
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "provider": name})
			return
		}
	}
	s.mu.Unlock()
	http.Error(w, "provider not found", http.StatusNotFound)
}

// adminTestProvider sends a small test message through a provider (admin) and
// records the result as the provider's latest status. The message goes from an
// account that uses the provider to itself, or to the address in an optional
// {"to": "..."} body. It does not count towards the account's quota.
func (s *Server) adminTestProvider(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		To string `json:"to"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.RLock()
	sender := s.prov[name]
	from := ""
	for f, a := range s.cfg.Accounts {
		// Pick the first by name, so repeated tests use the same account.
		if slices.Contains(accountProviders(a), name) && (from == "" || f < from) {
			from = f
		}
	}
	s.mu.RUnlock()
	if sender == nil {
		http.Error(w, "provider not found", http.StatusNotFound)
		return
	}
	if from == "" {
		http.Error(w, "no account uses this provider, add one before testing", http.StatusConflict)
		return
	}
	if req.To == "" {
		req.To = from
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	err := sender.Deliver(ctx, provider.Message{
		From:    from,
		To:      []string{req.To},
		Subject: "smtp-router provider test",
		Body:    "This is a test message from smtp-router.",
	})
	s.recordProvider(name, err)
	res := map[string]any{"ok": err == nil, "status": audit.StatusDelivered, "error": "", "from": from, "to": req.To}
	if err != nil {
		res["status"], res["error"] = audit.StatusError, err.Error()
	}
	writeJSON(w, http.StatusOK, res)
}

// adminListAccounts lists the configured accounts (admin).
func (s *Server) adminListAccounts(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	out := make([]map[string]any, 0, len(s.cfg.Accounts))
	for from, a := range s.cfg.Accounts {
		out = append(out, map[string]any{
			"from": from, "provider": a.Provider, "allocation": a.Allocation,
			"rate": map[string]int{"day": a.Rate.Day, "month": a.Rate.Month},
		})
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, out)
}

// adminDeleteAccount removes an account by from address (admin) and persists.
func (s *Server) adminDeleteAccount(w http.ResponseWriter, r *http.Request) {
	from := strings.ToLower(r.PathValue("from"))
	s.mu.Lock()
	if _, ok := s.cfg.Accounts[from]; !ok {
		s.mu.Unlock()
		http.Error(w, "account not found", http.StatusNotFound)
		return
	}
	delete(s.cfg.Accounts, from)
	delete(s.alloc, from)
	s.mu.Unlock()
	if !s.persistConfig(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "account": from})
}

// adminListClients lists clients by name (admin). Keys are never returned.
func (s *Server) adminListClients(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	out := make([]map[string]any, 0, len(s.cfg.Clients))
	for name, c := range s.cfg.Clients {
		out = append(out, map[string]any{"name": name, "note": c.Note, "allowed_from": c.AllowedFrom})
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, out)
}

// adminDeleteClient removes a client by name (admin) and persists.
func (s *Server) adminDeleteClient(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.mu.Lock()
	if _, ok := s.cfg.Clients[name]; !ok {
		s.mu.Unlock()
		http.Error(w, "client not found", http.StatusNotFound)
		return
	}
	delete(s.cfg.Clients, name)
	s.auth.Revoke(name)
	s.mu.Unlock()
	if !s.persistConfig(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "client": name})
}

// adminListRules lists the allowlist and denylist (admin).
func (s *Server) adminListRules(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	allow := append([]string{}, s.cfg.Allowlist...)
	deny := append([]string{}, s.cfg.Denylist...)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"allow": allow, "deny": deny})
}

// adminDeleteRule removes an allowlist or denylist entry (admin) and persists.
// It accepts the action+rule either as a JSON body or as query params
// (?action=allow&rule=...), so the frontend's bodyless DELETE works.
func (s *Server) adminDeleteRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // "allow" or "deny"
		Rule   string `json:"rule"`
	}
	// Prefer the body; fall back to query params (the web console sends a
	// bodyless DELETE, so query params are the reliable path).
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		req.Action = r.URL.Query().Get("action")
		req.Rule = r.URL.Query().Get("rule")
	}
	if req.Rule == "" || (req.Action != "allow" && req.Action != "deny") {
		http.Error(w, "action (allow|deny) and rule required", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	switch req.Action {
	case "allow":
		s.cfg.Allowlist = removeStr(s.cfg.Allowlist, req.Rule)
	case "deny":
		s.cfg.Denylist = removeStr(s.cfg.Denylist, req.Rule)
	}
	s.rules.Set(s.cfg.Allowlist, s.cfg.Denylist)
	s.mu.Unlock()
	if !s.persistConfig(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": req.Action, "rule": req.Rule})
}

// removeStr removes every occurrence of v from a slice.
func removeStr(in []string, v string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != v {
			out = append(out, s)
		}
	}
	return out
}

// persistConfig saves the in-memory config to disk when a path is set. On
// failure it answers the request and returns false: the change is live but
// would be lost on restart, and the admin has to know.
func (s *Server) persistConfig(w http.ResponseWriter) bool {
	if s.cfgPath == "" {
		return true
	}
	s.mu.RLock()
	err := s.cfg.Save(s.cfgPath)
	s.mu.RUnlock()
	if err != nil {
		log.Printf("persist config: %v", err)
		http.Error(w, "the change is active but could not be saved, so it will be lost on restart: "+err.Error(), http.StatusInternalServerError)
		return false
	}
	return true
}

// adminListAudit lists recent audit rows.
func (s *Server) adminListAudit(w http.ResponseWriter, r *http.Request) {
	rows, err := s.audit.List(limitParam(r, 100, 1000))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

// adminUsage returns per-account usage counters.
func (s *Server) adminUsage(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	accounts := make(map[string]map[string]int, len(s.cfg.Accounts))
	for name := range s.cfg.Accounts {
		d, m := s.limit.Usage(name)
		accounts[name] = map[string]int{"day": d, "month": m}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, accounts)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// randID returns a short random hex ID (for SMTP-sourced requests that carry
// no client-supplied request_id).
func randID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return hex.EncodeToString(b)
}
