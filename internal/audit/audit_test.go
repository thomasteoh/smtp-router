package audit

import (
	"testing"
	"time"
)

// TestListEmptyEmitsEmptyArray verifies an empty audit log returns an empty
// (non-nil) slice, so JSON marshals to [] not null (the web console iterates
// the response and would throw on null).
func TestListEmptyEmitsEmptyArray(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()
	rows, err := s.List(50)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if rows == nil {
		t.Fatal("List returned nil slice; want empty non-nil slice (JSON must emit [])")
	}
	if len(rows) != 0 {
		t.Fatalf("len = %d, want 0", len(rows))
	}
}

// TestUsageAt verifies quotas can be rebuilt from the log.
func TestUsageAt(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Date(2030, 5, 20, 12, 0, 0, 0, time.UTC)
	add := func(at time.Time, status string) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO audit (ts, client, from_addr, provider, status) VALUES (?, 'c', 'A@example.com', 'p', ?)`,
			at.Format(time.RFC3339), status); err != nil {
			t.Fatal(err)
		}
	}
	add(now, StatusDelivered)
	add(now, StatusError)
	add(now, StatusDenied)
	add(now.AddDate(0, 0, -1), StatusDelivered)
	add(now.AddDate(0, -1, 0), StatusDelivered)
	u, err := s.UsageAt(now)
	if err != nil {
		t.Fatal(err)
	}
	if u["a@example.com"] != (Usage{Day: 2, Month: 3}) {
		t.Fatalf("usage = %+v", u)
	}
	if n, err := s.Prune(now.AddDate(0, 0, -7)); err != nil || n != 1 {
		t.Fatalf("pruned = %d %v, want 1", n, err)
	}
}
