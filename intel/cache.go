package intel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, already a dependency of traffic/
)

// Cache is the local NVD response cache. It is a SQLite database so it
// survives restarts and can be copied between runs; an empty path opens an
// in-memory database, which is what tests and one-shot CLI runs use.
//
// Rows are kept after they expire: a stale row is still the best answer when
// the network is down, and Get lets the caller decide how old is too old.
type Cache struct {
	db *sql.DB
}

const cacheSchema = `
CREATE TABLE IF NOT EXISTS nvd_cache (
    key        TEXT PRIMARY KEY,
    body       BLOB NOT NULL,
    -- Unix seconds. SQLite has no native timestamp type, and the pure-Go
    -- driver hands TIMESTAMPTZ columns back as TEXT, which time.Time cannot
    -- scan.
    fetched_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nvd_cache_fetched ON nvd_cache(fetched_at);
`

// OpenCache opens (and creates if needed) the cache at path. An empty path
// uses an in-memory database. The parent directory is created when missing.
func OpenCache(path string) (*Cache, error) {
	dsn := ":memory:"
	if path != "" {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("intel cache: create %s: %w", dir, err)
			}
		}
		dsn = "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("intel cache: open: %w", err)
	}
	// SQLite writers serialize; one connection avoids SQLITE_BUSY between the
	// enricher's worker pool and the server's request handlers.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(cacheSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("intel cache: schema: %w", err)
	}
	return &Cache{db: db}, nil
}

// Close closes the underlying database.
func (c *Cache) Close() error {
	if c == nil || c.db == nil {
		return nil
	}
	return c.db.Close()
}

// Get returns the cached body for key. maxAge <= 0 accepts any age. ok is
// false when the key is absent; stale reports whether the row is older than
// maxAge (the body is returned either way).
func (c *Cache) Get(ctx context.Context, key string, maxAge time.Duration) (body []byte, stale bool, ok bool, err error) {
	if c == nil || c.db == nil {
		return nil, false, false, nil
	}
	var fetched int64
	err = c.db.QueryRowContext(ctx, `SELECT body, fetched_at FROM nvd_cache WHERE key = ?`, key).Scan(&body, &fetched)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, false, nil
	}
	if err != nil {
		return nil, false, false, err
	}
	if maxAge > 0 && time.Since(time.Unix(fetched, 0)) > maxAge {
		return body, true, true, nil
	}
	return body, false, true, nil
}

// Put stores body under key, replacing any previous row.
func (c *Cache) Put(ctx context.Context, key string, body []byte) error {
	return c.putAt(ctx, key, body, time.Now())
}

// putAt is Put with an explicit fetch time, so tests can age a row without
// sleeping.
func (c *Cache) putAt(ctx context.Context, key string, body []byte, at time.Time) error {
	if c == nil || c.db == nil {
		return nil
	}
	_, err := c.db.ExecContext(ctx,
		`INSERT INTO nvd_cache (key, body, fetched_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET body = excluded.body, fetched_at = excluded.fetched_at`,
		key, body, at.Unix())
	return err
}

// Count returns the number of cached rows (used by the status endpoint).
func (c *Cache) Count(ctx context.Context) (int, error) {
	if c == nil || c.db == nil {
		return 0, nil
	}
	var n int
	err := c.db.QueryRowContext(ctx, `SELECT count(*) FROM nvd_cache`).Scan(&n)
	return n, err
}
