// Package auth is the credential layer: a BoltDB credential store shared by
// postex, cloud and the agent worker, a lockout-aware password sprayer, a
// session-token capture/replay helper, and a hash-cracking MCP client stub.
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/boltutil"
	"github.com/Autumn-27/artex/memory"
	bolt "go.etcd.io/bbolt"
)

var credsBucket = []byte("credentials")

// Credential is one discovered account.
type Credential struct {
	Target    string    `json:"target"`
	Username  string    `json:"username"`
	Password  string    `json:"password,omitempty"`
	Kind      string    `json:"kind,omitempty"` // password, hash, token, key
	Source    string    `json:"source,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CredentialStore is a BoltDB-backed credential store.
type CredentialStore struct {
	db   *bolt.DB
	path string
	mem  *memory.Store
	mu   sync.Mutex
}

// Open opens (or reuses) the credential store at path.
func Open(path string) (*CredentialStore, error) {
	db, err := boltutil.Open(path)
	if err != nil {
		return nil, err
	}
	s := &CredentialStore{db: db, path: path}
	if err := s.init(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// New wraps an existing BoltDB handle without taking ownership of it.
func New(db *bolt.DB) *CredentialStore {
	s := &CredentialStore{db: db}
	_ = s.init()
	return s
}

// SetMemory attaches the target-memory store that receives discovered
// credentials.
func (s *CredentialStore) SetMemory(m *memory.Store) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.mem = m
	s.mu.Unlock()
}

func (s *CredentialStore) init() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(credsBucket)
		return err
	})
}

// Close releases the store's reference to the underlying file.
func (s *CredentialStore) Close() error {
	if s == nil || s.path == "" {
		return nil
	}
	return boltutil.Close(s.path)
}

func credKey(target, username string) []byte {
	return []byte(strings.ToLower(strings.TrimSpace(target)) + "\x00" + strings.TrimSpace(username))
}

// Put stores (or replaces) a credential and records it in target memory.
func (s *CredentialStore) Put(c Credential) error {
	if s == nil || s.db == nil {
		return errors.New("auth: credential store unavailable")
	}
	c.Target = strings.TrimSpace(c.Target)
	c.Username = strings.TrimSpace(c.Username)
	if c.Target == "" || c.Username == "" {
		return errors.New("auth: target and username are required")
	}
	if c.Kind == "" {
		c.Kind = "password"
	}
	c.UpdatedAt = time.Now().UTC()
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = s.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(credsBucket)
		if err != nil {
			return err
		}
		return b.Put(credKey(c.Target, c.Username), raw)
	}); err != nil {
		return err
	}
	if s.mem != nil {
		_ = s.mem.RecordCredential(c.Target, c.Username+":"+c.Password)
	}
	return nil
}

// Get returns one credential.
func (s *CredentialStore) Get(target, username string) (Credential, bool, error) {
	if s == nil || s.db == nil {
		return Credential{}, false, nil
	}
	var c Credential
	found := false
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(credsBucket)
		if b == nil {
			return nil
		}
		raw := b.Get(credKey(target, username))
		if raw == nil {
			return nil
		}
		found = true
		return json.Unmarshal(raw, &c)
	})
	return c, found, err
}

// List returns every credential for target, sorted by username.
func (s *CredentialStore) List(target string) ([]Credential, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	prefix := []byte(strings.ToLower(strings.TrimSpace(target)) + "\x00")
	var out []Credential
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(credsBucket)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.Seek(prefix); k != nil && strings.HasPrefix(string(k), string(prefix)); k, v = c.Next() {
			var cred Credential
			if json.Unmarshal(v, &cred) == nil {
				out = append(out, cred)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, err
}

// Delete removes one credential.
func (s *CredentialStore) Delete(target, username string) error {
	if s == nil || s.db == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(credsBucket)
		if b == nil {
			return nil
		}
		return b.Delete(credKey(target, username))
	})
}

// All returns every credential in the store.
func (s *CredentialStore) All() ([]Credential, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	var out []Credential
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(credsBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var c Credential
			if json.Unmarshal(v, &c) == nil {
				out = append(out, c)
			}
			return nil
		})
	})
	return out, err
}

// String never leaks a password: it is used in logs.
func (c Credential) String() string {
	return fmt.Sprintf("%s@%s (%s)", c.Username, c.Target, c.Kind)
}

var (
	defaultMu sync.RWMutex
	defaultS  *CredentialStore
)

// SetDefault installs the process-wide credential store.
func SetDefault(s *CredentialStore) {
	defaultMu.Lock()
	defaultS = s
	defaultMu.Unlock()
}

// Default returns the process-wide credential store, or nil.
func Default() *CredentialStore {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	return defaultS
}
