package intel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Engagement memory kinds. One row is one fact about an engagement, keyed by
// (session, kind, key) so a re-run updates the fact instead of duplicating it.
const (
	MemSubdomain  = "subdomain"
	MemPort       = "port"
	MemCredential = "credential"
	MemVuln       = "vulnerability"
	MemAttempt    = "attempt" // a technique that was tried and did not work
)

// MemoryEntry is one stored fact.
type MemoryEntry struct {
	Session   string    `json:"session"`
	Kind      string    `json:"kind"`
	Key       string    `json:"key"`   // host, host:port, user@host, host+CVE, technique
	Value     string    `json:"value"` // free-form detail (JSON or text)
	Source    string    `json:"source,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Memory is the cross-run engagement store. It is SQLite-backed so it works
// with no server and survives restarts. It records what an engagement has
// already established; it never contacts a target.
type Memory struct {
	db *sql.DB
}

const memorySchema = `
CREATE TABLE IF NOT EXISTS engagement_memory (
    session    TEXT NOT NULL,
    kind       TEXT NOT NULL,
    key        TEXT NOT NULL,
    value      TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (session, kind, key)
);
CREATE INDEX IF NOT EXISTS engagement_memory_kind ON engagement_memory(session, kind);
`

// OpenMemory opens or creates the memory database at path. An empty path uses
// an in-memory database.
func OpenMemory(path string) (*Memory, error) {
	dsn := ":memory:"
	if path != "" {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("intel memory: create %s: %w", dir, err)
			}
		}
		dsn = "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("intel memory: open: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(memorySchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("intel memory: schema: %w", err)
	}
	return &Memory{db: db}, nil
}

// Close closes the database.
func (m *Memory) Close() error {
	if m == nil || m.db == nil {
		return nil
	}
	return m.db.Close()
}

// Put records a fact, replacing any previous value for the same key.
func (m *Memory) Put(ctx context.Context, e MemoryEntry) error {
	if m == nil || m.db == nil {
		return errors.New("intel memory: not open")
	}
	if strings.TrimSpace(e.Session) == "" || strings.TrimSpace(e.Kind) == "" || strings.TrimSpace(e.Key) == "" {
		return errors.New("intel memory: session, kind and key are required")
	}
	_, err := m.db.ExecContext(ctx,
		`INSERT INTO engagement_memory (session, kind, key, value, source, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(session, kind, key) DO UPDATE SET
		   value = excluded.value, source = excluded.source, updated_at = excluded.updated_at`,
		e.Session, e.Kind, e.Key, e.Value, e.Source, time.Now().Unix())
	return err
}

// Get returns one fact.
func (m *Memory) Get(ctx context.Context, session, kind, key string) (MemoryEntry, bool, error) {
	if m == nil || m.db == nil {
		return MemoryEntry{}, false, errors.New("intel memory: not open")
	}
	e := MemoryEntry{Session: session, Kind: kind, Key: key}
	var ts int64
	err := m.db.QueryRowContext(ctx,
		`SELECT value, source, updated_at FROM engagement_memory WHERE session = ? AND kind = ? AND key = ?`,
		session, kind, key).Scan(&e.Value, &e.Source, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return MemoryEntry{}, false, nil
	}
	if err != nil {
		return MemoryEntry{}, false, err
	}
	e.UpdatedAt = time.Unix(ts, 0).UTC()
	return e, true, nil
}

// List returns every fact of one kind for a session, newest first. An empty
// kind returns every kind, which is what the CLI does when --kind is omitted.
func (m *Memory) List(ctx context.Context, session, kind string) ([]MemoryEntry, error) {
	if m == nil || m.db == nil {
		return nil, errors.New("intel memory: not open")
	}
	query := `SELECT kind, key, value, source, updated_at FROM engagement_memory
		 WHERE session = ?`
	args := []any{session}
	if strings.TrimSpace(kind) != "" {
		query += ` AND kind = ?`
		args = append(args, kind)
	}
	query += ` ORDER BY updated_at DESC, key ASC`
	rows, err := m.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemoryEntry
	for rows.Next() {
		e := MemoryEntry{Session: session}
		var ts int64
		if err := rows.Scan(&e.Kind, &e.Key, &e.Value, &e.Source, &ts); err != nil {
			return nil, err
		}
		e.UpdatedAt = time.Unix(ts, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// Sessions lists the sessions the store knows about.
func (m *Memory) Sessions(ctx context.Context) ([]string, error) {
	if m == nil || m.db == nil {
		return nil, errors.New("intel memory: not open")
	}
	rows, err := m.db.QueryContext(ctx, `SELECT DISTINCT session FROM engagement_memory ORDER BY session`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// KnownConfirmed reports whether a host+CVE pair was already confirmed in this
// engagement. The agent loop uses it to skip re-testing a vulnerability the
// engagement has already established.
func (m *Memory) KnownConfirmed(ctx context.Context, session, host, cve string) bool {
	key := vulnKey(host, cve)
	if key == "" {
		return false
	}
	_, ok, err := m.Get(ctx, session, MemVuln, key)
	return err == nil && ok
}

// RecordConfirmedVuln stores a confirmed host+CVE pair.
func (m *Memory) RecordConfirmedVuln(ctx context.Context, session, host, cve, detail string) error {
	key := vulnKey(host, cve)
	if key == "" {
		return errors.New("intel memory: a host and a CVE (or title) are required")
	}
	return m.Put(ctx, MemoryEntry{Session: session, Kind: MemVuln, Key: key, Value: detail, Source: "finding"})
}

// RecordAttempt stores a technique that was tried on a host and did not work,
// so a later run does not repeat it blindly.
func (m *Memory) RecordAttempt(ctx context.Context, session, host, technique, outcome string) error {
	if strings.TrimSpace(host) == "" || strings.TrimSpace(technique) == "" {
		return errors.New("intel memory: host and technique are required")
	}
	return m.Put(ctx, MemoryEntry{
		Session: session, Kind: MemAttempt,
		Key:   strings.ToLower(host) + "|" + strings.ToLower(technique),
		Value: outcome, Source: "agent",
	})
}

// AttemptTried reports whether a technique was already tried on a host.
func (m *Memory) AttemptTried(ctx context.Context, session, host, technique string) bool {
	_, ok, err := m.Get(ctx, session, MemAttempt, strings.ToLower(host)+"|"+strings.ToLower(technique))
	return err == nil && ok
}

// vulnKey normalizes a host+CVE pair into a stable key.
func vulnKey(host, cve string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if host == "" || cve == "" {
		return ""
	}
	return host + "|" + cve
}
