// Package memory is the BoltDB-backed per-target session memory. It records
// what an engagement already learned about a host (credentials, confirmed
// vulnerabilities, failed payloads, the last exploit method and free notes) so
// every later session on the same target starts with prior context.
package memory

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/boltutil"
	bolt "go.etcd.io/bbolt"
)

// Field names accepted by Update.
const (
	FieldLastExploitMethod = "last_exploit_method"
	FieldSuccessfulCreds   = "successful_creds"
	FieldConfirmedVulns    = "confirmed_vulns"
	FieldFailedPayloads    = "failed_payloads"
	FieldNotes             = "notes"
)

var sessionsBucket = []byte("sessions")

// TargetMemory is the stored context for one target.
type TargetMemory struct {
	Target            string    `json:"target"`
	LastExploitMethod string    `json:"last_exploit_method,omitempty"`
	SuccessfulCreds   []string  `json:"successful_creds,omitempty"`
	ConfirmedVulns    []string  `json:"confirmed_vulns,omitempty"`
	FailedPayloads    []string  `json:"failed_payloads,omitempty"`
	Notes             []string  `json:"notes,omitempty"`
	LastSeen          time.Time `json:"last_seen"`
}

// Store is a BoltDB handle. It is safe for concurrent use.
type Store struct {
	db   *bolt.DB
	path string
	mu   sync.Mutex
}

// Open opens (or reuses) the store at path.
func Open(path string) (*Store, error) {
	db, err := boltutil.Open(path)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, path: path}
	if err := s.init(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// New wraps an existing BoltDB handle without taking ownership of it.
func New(db *bolt.DB) *Store {
	s := &Store{db: db}
	_ = s.init()
	return s
}

func (s *Store) init() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(sessionsBucket)
		return err
	})
}

// Close releases the store's reference to the underlying file.
func (s *Store) Close() error {
	if s == nil || s.path == "" {
		return nil
	}
	return boltutil.Close(s.path)
}

// Recall returns the stored context for target.
func (s *Store) Recall(target string) (TargetMemory, bool, error) {
	target = normalize(target)
	if s == nil || s.db == nil || target == "" {
		return TargetMemory{}, false, nil
	}
	var out TargetMemory
	found := false
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(sessionsBucket)
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(target))
		if raw == nil {
			return nil
		}
		found = true
		return json.Unmarshal(raw, &out)
	})
	if err != nil {
		return TargetMemory{}, false, err
	}
	return out, found, nil
}

// Update sets or appends one field for target. List fields append a value
// unless it is already present; last_exploit_method replaces the value.
func (s *Store) Update(target, field, value string) error {
	target = normalize(target)
	field = strings.TrimSpace(field)
	if target == "" || field == "" {
		return errors.New("memory: target and field are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(sessionsBucket)
		if err != nil {
			return err
		}
		var m TargetMemory
		if raw := b.Get([]byte(target)); raw != nil {
			_ = json.Unmarshal(raw, &m)
		}
		m.Target = target
		m.LastSeen = time.Now().UTC()
		switch field {
		case FieldLastExploitMethod:
			m.LastExploitMethod = value
		case FieldSuccessfulCreds:
			m.SuccessfulCreds = appendUnique(m.SuccessfulCreds, value)
		case FieldConfirmedVulns:
			m.ConfirmedVulns = appendUnique(m.ConfirmedVulns, value)
		case FieldFailedPayloads:
			m.FailedPayloads = appendUnique(m.FailedPayloads, value)
		case FieldNotes:
			m.Notes = appendUnique(m.Notes, value)
		default:
			return fmt.Errorf("memory: unknown field %q", field)
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return err
		}
		return b.Put([]byte(target), raw)
	})
}

// RecordCredential stores a successful credential string for target.
func (s *Store) RecordCredential(target, credential string) error {
	return s.Update(target, FieldSuccessfulCreds, credential)
}

// RecordVuln stores a confirmed vulnerability for target.
func (s *Store) RecordVuln(target, vuln string) error {
	return s.Update(target, FieldConfirmedVulns, vuln)
}

// RecordTechnique stores a confirmed technique for target.
func (s *Store) RecordTechnique(target, technique string) error {
	return s.Update(target, FieldConfirmedVulns, "technique:"+technique)
}

// RecordAttackPath stores the final attack path for target.
func (s *Store) RecordAttackPath(target, path string) error {
	return s.Update(target, FieldNotes, "attack_path: "+path)
}

// PriorContext renders the "Previously on this target" block injected into the
// planner's system prompt. It returns "" when nothing is stored.
func (s *Store) PriorContext(target string) string {
	m, ok, err := s.Recall(target)
	if err != nil || !ok {
		return ""
	}
	var b strings.Builder
	b.WriteString("Previously on this target")
	if target != "" {
		b.WriteString(" (" + target + ")")
	}
	b.WriteString(":")
	if m.LastExploitMethod != "" {
		b.WriteString("\n- last exploit method: " + m.LastExploitMethod)
	}
	if len(m.SuccessfulCreds) > 0 {
		b.WriteString("\n- successful credentials: " + strings.Join(m.SuccessfulCreds, ", "))
	}
	if len(m.ConfirmedVulns) > 0 {
		b.WriteString("\n- confirmed vulnerabilities/techniques: " + strings.Join(m.ConfirmedVulns, ", "))
	}
	if len(m.FailedPayloads) > 0 {
		b.WriteString("\n- payloads that failed: " + strings.Join(m.FailedPayloads, ", "))
	}
	if len(m.Notes) > 0 {
		b.WriteString("\n- notes: " + strings.Join(m.Notes, "; "))
	}
	if !m.LastSeen.IsZero() {
		b.WriteString("\n- last seen: " + m.LastSeen.Format(time.RFC3339))
	}
	return b.String()
}

// Prune drops entries whose LastSeen is older than days. It returns the number
// removed.
func (s *Store) Prune(days int) (int, error) {
	if days <= 0 {
		days = 90
	}
	if s == nil || s.db == nil {
		return 0, nil
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(sessionsBucket)
		if b == nil {
			return nil
		}
		var keys [][]byte
		_ = b.ForEach(func(k, v []byte) error {
			var m TargetMemory
			if json.Unmarshal(v, &m) == nil && m.LastSeen.Before(cutoff) {
				keys = append(keys, append([]byte(nil), k...))
			}
			return nil
		})
		for _, k := range keys {
			if err := b.Delete(k); err != nil {
				return err
			}
			removed++
		}
		return nil
	})
	return removed, err
}

// Targets lists every stored target.
func (s *Store) Targets() ([]string, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	var out []string
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(sessionsBucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, _ []byte) error {
			out = append(out, string(k))
			return nil
		})
	})
	return out, err
}

func appendUnique(list []string, v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return list
	}
	for _, s := range list {
		if s == v {
			return list
		}
	}
	return append(list, v)
}

func normalize(target string) string {
	return strings.ToLower(strings.TrimSpace(target))
}

var (
	defaultMu sync.RWMutex
	defaultS  *Store
)

// SetDefault installs the process-wide store used by the agent tools.
func SetDefault(s *Store) {
	defaultMu.Lock()
	defaultS = s
	defaultMu.Unlock()
}

// Default returns the process-wide store, or nil.
func Default() *Store {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	return defaultS
}
