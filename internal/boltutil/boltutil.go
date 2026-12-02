// Package boltutil opens BoltDB files once per process. auth and memory both
// use it so the same file is never opened twice (BoltDB takes an exclusive
// file lock, and a second Open would fail or corrupt state).
package boltutil

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	bolt "go.etcd.io/bbolt"
)

var (
	mu    sync.Mutex
	open  = map[string]*bolt.DB{}
	refs  = map[string]int{}
)

// Open returns the process-wide handle for path, opening it on first use. The
// caller must call Close when done; the file is closed after the last Close.
func Open(path string) (*bolt.DB, error) {
	if path == "" {
		return nil, fmt.Errorf("boltutil: empty path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("boltutil: resolve %s: %w", path, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if db := open[abs]; db != nil {
		refs[abs]++
		return db, nil
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, fmt.Errorf("boltutil: create %s: %w", filepath.Dir(abs), err)
	}
	db, err := bolt.Open(abs, 0o600, nil)
	if err != nil {
		return nil, fmt.Errorf("boltutil: open %s: %w", abs, err)
	}
	open[abs] = db
	refs[abs] = 1
	return db, nil
}

// Close releases one reference to path's handle.
func Close(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	db := open[abs]
	if db == nil {
		return nil
	}
	refs[abs]--
	if refs[abs] > 0 {
		return nil
	}
	delete(open, abs)
	delete(refs, abs)
	return db.Close()
}
