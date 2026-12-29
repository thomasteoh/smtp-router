// Package webhook posts send outcomes to configured endpoints with an HMAC
// signature so receivers can verify authenticity.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/thomasteoh/smtp-router/internal/config"
)

// Event names.
const (
	EventDelivered   = "delivered"
	EventRateLimited = "rate_limited"
	EventError       = "error"
	EventDenied      = "denied"
)

const (
	workers   = 4
	queueSize = 1000
)

type delivery struct {
	hook  config.Webhook
	event string
	body  []byte
}

// Dispatcher posts webhooks to configured endpoints from background workers,
// so a slow endpoint never holds up a send.
type Dispatcher struct {
	webhooks []config.Webhook
	client   *http.Client

	mu     sync.RWMutex // guards closed against sends on jobs
	closed bool
	jobs   chan delivery
	wg     sync.WaitGroup
}

// New builds a Dispatcher. Workers start only when there are endpoints.
func New(ws []config.Webhook) *Dispatcher {
	d := &Dispatcher{
		webhooks: ws,
		client:   &http.Client{Timeout: 10 * time.Second},
		jobs:     make(chan delivery, queueSize),
	}
	if len(ws) == 0 {
		return d
	}
	for range workers {
		d.wg.Go(func() {
			for j := range d.jobs {
				d.post(j)
			}
		})
	}
	return d
}

// Fire queues a webhook for the given event and returns immediately. Delivery
// is best effort with no retry: failures are logged and never fail the send.
// The event name and a UTC timestamp are added to the payload.
func (d *Dispatcher) Fire(event string, payload map[string]any) {
	if d == nil || len(d.webhooks) == 0 {
		return
	}
	body := map[string]any{"event": event, "timestamp": time.Now().UTC().Format(time.RFC3339)}
	for k, v := range payload {
		body[k] = v
	}
	b, err := json.Marshal(body)
	if err != nil {
		log.Printf("webhook: encode %s: %v", event, err)
		return
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return
	}
	for _, w := range d.webhooks {
		if !wants(w.Events, event) {
			continue
		}
		select {
		case d.jobs <- delivery{hook: w, event: event, body: b}:
		default:
			log.Printf("webhook: queue full, dropped %s event", event)
		}
	}
}

// Close stops accepting events and waits for queued ones until ctx is done.
func (d *Dispatcher) Close(ctx context.Context) {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.jobs)
	}
	d.mu.Unlock()
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (d *Dispatcher) post(j delivery) {
	req, err := http.NewRequest(http.MethodPost, j.hook.URL, bytes.NewReader(j.body))
	if err != nil {
		log.Printf("webhook: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Smtp-Router-Event", j.event)
	if j.hook.Secret != "" {
		req.Header.Set("X-Smtp-Router-Signature", Sign([]byte(j.hook.Secret), j.body))
	}
	resp, err := d.client.Do(req)
	if err != nil {
		log.Printf("webhook: %s event: %v", j.event, err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		log.Printf("webhook: %s event: endpoint returned %d", j.event, resp.StatusCode)
	}
}

func wants(events []string, event string) bool {
	return len(events) == 0 || slices.Contains(events, event) || slices.Contains(events, "*")
}

// Sign returns the hex HMAC-SHA256 of body.
func Sign(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
