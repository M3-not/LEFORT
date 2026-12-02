// Package oob defines the out-of-band callback interface used by the JWT
// jku/x5u, gRPC and deserialization checks. The concrete callback server from the
// prior batch can be plugged in with SetServer; until then Stub records issued
// tokens locally so the callers compile and tests stay hermetic.
package oob

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
)

// Server is the callback surface the offensive tools need.
type Server interface {
	// URL returns a unique callback URL for token.
	URL(token string) string
	// Received reports whether token has been observed.
	Received(token string) bool
}

// Stub is an in-memory implementation for tests and for the pre-merge window.
type Stub struct {
	Base string
	mu   sync.Mutex
	seen map[string]bool
}

// NewStub builds a stub rooted at base (e.g. "https://oob.example").
func NewStub(base string) *Stub {
	return &Stub{Base: base, seen: map[string]bool{}}
}

// URL returns base + "/" + token.
func (s *Stub) URL(token string) string {
	if s == nil {
		return ""
	}
	if token == "" {
		token = NewToken()
	}
	return s.Base + "/" + token
}

// Received reports whether token was marked.
func (s *Stub) Received(token string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[token]
}

// Mark records a callback (used by the real server's webhook handler).
func (s *Stub) Mark(token string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.seen[token] = true
	s.mu.Unlock()
}

// NewToken returns a random callback token.
func NewToken() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

var (
	mu     sync.RWMutex
	server Server
)

// SetServer installs the process-wide callback server.
func SetServer(s Server) {
	mu.Lock()
	server = s
	mu.Unlock()
}

// Current returns the installed server, or nil.
func Current() Server {
	mu.RLock()
	defer mu.RUnlock()
	return server
}
