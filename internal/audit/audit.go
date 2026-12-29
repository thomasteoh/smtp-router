// Package audit records each send in an embedded SQLite database. The log is
// durable across restarts and stores only metadata — never message content.
package audit

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no CGO)
)

// Status values recorded per send.
const (
	StatusDelivered   = "delivered"
	StatusRateLimited = "rate_limited"
	StatusError       = "error"
	StatusDenied      = "denied"
)

// Store is a durable audit log backed by SQLite.
type Store struct {
	db *sql.DB
}

// Open opens (and creates if needed) the SQLite audit database at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("open audit db: %w", err)
	}
	// Serialise writes in this process. The busy timeout covers other processes
	// such as the CLI and the container health check.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts TEXT NOT NULL,
		client TEXT NOT NULL,
		from_addr TEXT NOT NULL,
		provider TEXT NOT NULL,
		status TEXT NOT NULL,
		error TEXT NOT NULL DEFAULT '',
		request_id TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		return nil, fmt.Errorf("create audit table: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts)`); err != nil {
		return nil, fmt.Errorf("create audit index: %w", err)
	}
	// provider_status tracks the latest delivery/test outcome per provider
	// (status, last used timestamp, last error). One row per provider name.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS provider_status (
		name TEXT PRIMARY KEY,
		status TEXT NOT NULL,
		last_used TEXT NOT NULL,
		last_error TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		return nil, fmt.Errorf("create provider_status table: %w", err)
	}
	return &Store{db: db}, nil
}

// Record writes one audit row. It never logs message content.
func (s *Store) Record(client, from, provider, status, errMsg, requestID string) error {
	ts := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`INSERT INTO audit (ts, client, from_addr, provider, status, error, request_id)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, ts, client, from, provider, status, errMsg, requestID)
	if err != nil {
		return fmt.Errorf("record audit: %w", err)
	}
	return nil
}

// Row is one audit entry.
type Row struct {
	ID        int64  `json:"id"`
	TS        string `json:"ts"`
	Client    string `json:"client"`
	From      string `json:"from"`
	Provider  string `json:"provider"`
	Status    string `json:"status"`
	Error     string `json:"error"`
	RequestID string `json:"request_id"`
}

// ProviderStatus is the latest recorded outcome for a provider.
type ProviderStatus struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	LastUsed  string `json:"last_used"` // RFC3339 timestamp (empty when never used)
	LastError string `json:"last_error"`
}

// RecordProviderStatus upserts the latest delivery/test outcome for a
// provider. Status is typically audit.StatusDelivered or audit.StatusError;
// lastError is the failure message (empty on success).
func (s *Store) RecordProviderStatus(name, status, lastError string) error {
	ts := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`INSERT INTO provider_status (name, status, last_used, last_error)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET status=excluded.status,
			last_used=excluded.last_used, last_error=excluded.last_error`,
		name, status, ts, lastError)
	if err != nil {
		return fmt.Errorf("record provider status: %w", err)
	}
	return nil
}

// ProviderStatuses returns the status row for every provider that has one,
// keyed by provider name. Providers never used have no row.
func (s *Store) ProviderStatuses() (map[string]ProviderStatus, error) {
	rows, err := s.db.Query(`SELECT name, status, last_used, last_error FROM provider_status`)
	if err != nil {
		return nil, fmt.Errorf("list provider status: %w", err)
	}
	defer rows.Close()
	out := make(map[string]ProviderStatus)
	for rows.Next() {
		var st ProviderStatus
		if err := rows.Scan(&st.Name, &st.Status, &st.LastUsed, &st.LastError); err != nil {
			return nil, err
		}
		out[st.Name] = st
	}
	return out, rows.Err()
}

// List returns the most recent audit rows, newest first, limited to n
// (0 = all).
func (s *Store) List(n int) ([]Row, error) {
	q := "SELECT id, ts, client, from_addr, provider, status, error, request_id FROM audit ORDER BY id DESC"
	if n > 0 {
		// #nosec G202 -- n is an int formatted with %d (no string interpolation),
		// so no SQL injection is possible.
		q += fmt.Sprintf(" LIMIT %d", n)
	}
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, fmt.Errorf("list audit: %w", err)
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.ID, &r.TS, &r.Client, &r.From, &r.Provider, &r.Status, &r.Error, &r.RequestID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if out == nil {
		out = []Row{} // emit [] not null (frontend iterates the response)
	}
	return out, rows.Err()
}

// Usage is an account's send count in a day and in a month.
type Usage struct {
	Day   int
	Month int
}

// UsageAt counts send attempts per from address (lower case) for the UTC day
// and month containing now. Delivered and failed sends count; refused ones do
// not. It is used to restore quotas after a restart.
func (s *Store) UsageAt(now time.Time) (map[string]Usage, error) {
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	rows, err := s.db.Query(`SELECT lower(from_addr), SUM(ts >= ?), COUNT(*) FROM audit
		WHERE ts >= ? AND status IN (?, ?) GROUP BY lower(from_addr)`,
		day, month, StatusDelivered, StatusError)
	if err != nil {
		return nil, fmt.Errorf("audit usage: %w", err)
	}
	defer rows.Close()
	out := map[string]Usage{}
	for rows.Next() {
		var from string
		var u Usage
		if err := rows.Scan(&from, &u.Day, &u.Month); err != nil {
			return nil, err
		}
		out[from] = u
	}
	return out, rows.Err()
}

// Count returns the number of rows in a given status (empty = all).
func (s *Store) Count(status string) (int, error) {
	q := "SELECT COUNT(*) FROM audit"
	if status != "" {
		q += " WHERE status = ?"
	}
	var n int
	var err error
	if status != "" {
		err = s.db.QueryRow(q, status).Scan(&n)
	} else {
		err = s.db.QueryRow(q).Scan(&n)
	}
	if err != nil {
		return 0, fmt.Errorf("count audit: %w", err)
	}
	return n, nil
}

// Prune removes rows older than the given cutoff (0 disables). Returns rows
// removed.
func (s *Store) Prune(cutoff time.Time) (int, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	res, err := s.db.Exec("DELETE FROM audit WHERE ts < ?", cutoff.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, fmt.Errorf("prune audit: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }
