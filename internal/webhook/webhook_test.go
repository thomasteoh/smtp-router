package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/thomasteoh/smtp-router/internal/config"
)

func TestFireSignsAndFilters(t *testing.T) {
	type call struct {
		event, sig string
		body       []byte
	}
	calls := make(chan call, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls <- call{r.Header.Get("X-Smtp-Router-Event"), r.Header.Get("X-Smtp-Router-Signature"), b}
	}))
	defer srv.Close()
	d := New([]config.Webhook{{URL: srv.URL, Events: []string{EventDelivered}, Secret: "s"}})
	d.Fire(EventDenied, map[string]any{"from": "x"})
	d.Fire(EventDelivered, map[string]any{"from": "a@example.com"})
	d.Close(t.Context())
	if len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
	c := <-calls
	if c.event != EventDelivered || c.sig != Sign([]byte("s"), c.body) {
		t.Errorf("event = %q, signature = %q", c.event, c.sig)
	}
	var p map[string]any
	_ = json.Unmarshal(c.body, &p)
	if p["event"] != EventDelivered || p["from"] != "a@example.com" || p["timestamp"] == nil {
		t.Errorf("payload = %v", p)
	}
	d.Fire(EventDelivered, nil) // must not panic after Close
}

func TestSlowEndpointDoesNotBlock(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	d := New([]config.Webhook{{URL: srv.URL}})
	start := time.Now()
	for range 20 {
		d.Fire(EventDelivered, map[string]any{})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	d.Close(ctx)
	if e := time.Since(start); e > 3*time.Second {
		t.Fatalf("blocked for %s", e)
	}
}

func TestNilDispatcher(t *testing.T) {
	var d *Dispatcher
	d.Fire(EventDelivered, nil)
}
