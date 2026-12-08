// Package oob is the out-of-band (OOB) callback surface used by the JWT
// jku/x5u, gRPC and deserialization checks.
//
// A CallbackServer issues cryptographically random callback tokens, records
// every hit (source IP, method, path, headers, a size-limited body, timestamp
// and the test it belongs to) and exposes an authenticated read/delete API.
// The capture endpoint itself is deliberately unauthenticated: the target must
// be able to reach it without credentials. Everything else fails closed.
package oob

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Server is the minimal callback surface the offensive tools need. A concrete
// *CallbackServer implements it; tests may use a lighter implementation.
type Server interface {
	// URL returns a unique callback URL for token.
	URL(token string) string
	// Received reports whether token has been observed.
	Received(token string) bool
}

// Registrar is the optional richer surface implemented by *CallbackServer. The
// red-team tools use it to tie a callback to the task/scan that created it.
type Registrar interface {
	Register(Registration) (Registration, error)
	Attribute(token, findingID string) bool
}

// Registration is one issued callback token and what created it.
type Registration struct {
	Token     string    `json:"token"`
	TestID    string    `json:"test_id,omitempty"`
	ScanID    string    `json:"scan_id,omitempty"`
	FindingID string    `json:"finding_id,omitempty"`
	Purpose   string    `json:"purpose,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Expired reports whether the registration is past its lifetime at now.
func (r Registration) Expired(now time.Time) bool {
	return !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt)
}

// Hit is one captured callback.
type Hit struct {
	ID            string              `json:"id"`
	Token         string              `json:"token"`
	SourceIP      string              `json:"source_ip"`
	Method        string              `json:"method"`
	Path          string              `json:"path"`
	Query         string              `json:"query,omitempty"`
	Headers       map[string][]string `json:"headers,omitempty"`
	Body          []byte              `json:"body,omitempty"`
	BodyTruncated bool                `json:"body_truncated,omitempty"`
	ContentType   string              `json:"content_type,omitempty"`
	ReceivedAt    time.Time           `json:"received_at"`
	// CorrelationID is the caller-supplied X-Correlation-ID (or ?cid=), falling
	// back to the callback token.
	CorrelationID string `json:"correlation_id"`
	TestID        string `json:"test_id,omitempty"`
	ScanID        string `json:"scan_id,omitempty"`
	FindingID     string `json:"finding_id,omitempty"`
	Purpose       string `json:"purpose,omitempty"`
}

// Config configures a CallbackServer. Zero values select safe defaults.
type Config struct {
	// BaseURL is the externally reachable root of the capture endpoint, e.g.
	// "https://oob.example". It is never auto-detected: an empty value makes
	// URL return "" so OOB-dependent tests fail closed.
	BaseURL string
	// ListenAddr is where the capture listener binds (default ":8789"). It is
	// separate from BaseURL on purpose: the bind address is never assumed to be
	// reachable from a target.
	ListenAddr string
	// APIToken authenticates retrieval and deletion. Empty disables the API.
	APIToken string
	// MaxBodyBytes caps a captured body (default 1 MiB).
	MaxBodyBytes int64
	// TokenTTL is how long a registration accepts hits (default 24h).
	TokenTTL time.Duration
	// Retention is how long hits are kept (default 7 days).
	Retention time.Duration
	// RateLimitPerMinute caps hits per source IP (0 disables the limiter).
	RateLimitPerMinute int
	// Now is a test seam; nil uses time.Now.
	Now func() time.Time
}

func (c Config) withDefaults() Config {
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = 1 << 20
	}
	if c.TokenTTL <= 0 {
		c.TokenTTL = 24 * time.Hour
	}
	if c.Retention <= 0 {
		c.Retention = 7 * 24 * time.Hour
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// ErrTokenExpired is returned when a callback arrives for an expired token.
var ErrTokenExpired = errors.New("oob: callback token expired")

// ErrUnknownToken is returned when a callback arrives for an unknown token.
var ErrUnknownToken = errors.New("oob: unknown callback token")

// CallbackServer is the in-process OOB receiver.
type CallbackServer struct {
	cfg Config

	mu    sync.Mutex
	regs  map[string]*Registration
	hits  map[string][]Hit
	order []string // registration order, for stable listing
	rate  map[string]*rateWindow

	obsMu sync.RWMutex
	onHit func(Registration, Hit) // optional observer, called after a hit is stored
}

type rateWindow struct {
	start time.Time
	count int
}

// New builds a CallbackServer.
func New(cfg Config) *CallbackServer {
	return &CallbackServer{
		cfg:  cfg.withDefaults(),
		regs: map[string]*Registration{},
		hits: map[string][]Hit{},
		rate: map[string]*rateWindow{},
	}
}

// Config returns the effective configuration.
func (s *CallbackServer) Config() Config { return s.cfg }

// SetHitObserver installs a callback invoked once for every stored hit, after
// the hit is recorded and the server lock is released. It is how the server
// turns a callback into an auto-candidate finding. Passing nil removes it.
// The observer runs on the capture goroutine, so it must be quick and must not
// call back into the CallbackServer's mutating methods.
func (s *CallbackServer) SetHitObserver(fn func(Registration, Hit)) {
	if s == nil {
		return
	}
	s.obsMu.Lock()
	s.onHit = fn
	s.obsMu.Unlock()
}

// notifyHit calls the installed observer, if any.
func (s *CallbackServer) notifyHit(reg Registration, h Hit) {
	if s == nil {
		return
	}
	s.obsMu.RLock()
	fn := s.onHit
	s.obsMu.RUnlock()
	if fn != nil {
		fn(reg, h)
	}
}

// URL returns the callback URL for token. token may be empty, in which case a
// fresh random token is used. An empty BaseURL yields "" (fail closed).
func (s *CallbackServer) URL(token string) string {
	if s == nil {
		return ""
	}
	base := strings.TrimRight(strings.TrimSpace(s.cfg.BaseURL), "/")
	if base == "" {
		return ""
	}
	if token == "" {
		token = NewToken()
	}
	return base + "/c/" + token
}

// Register issues a token (or uses reg.Token when set) and records the
// correlation metadata.
func (s *CallbackServer) Register(reg Registration) (Registration, error) {
	if s == nil {
		return Registration{}, errors.New("oob: nil server")
	}
	now := s.cfg.Now()
	if reg.Token == "" {
		reg.Token = NewToken()
	}
	if reg.CreatedAt.IsZero() {
		reg.CreatedAt = now
	}
	if reg.ExpiresAt.IsZero() {
		reg.ExpiresAt = now.Add(s.cfg.TokenTTL)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.regs[reg.Token]; !ok {
		s.order = append(s.order, reg.Token)
	}
	cp := reg
	s.regs[reg.Token] = &cp
	return cp, nil
}

// Attribute links an issued token to the finding it produced.
func (s *CallbackServer) Attribute(token, findingID string) bool {
	if s == nil || token == "" || findingID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	reg := s.regs[token]
	if reg == nil {
		return false
	}
	reg.FindingID = findingID
	for i := range s.hits[token] {
		s.hits[token][i].FindingID = findingID
	}
	return true
}

// Registration returns the registration for token.
func (s *CallbackServer) Registration(token string) (Registration, bool) {
	if s == nil {
		return Registration{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	reg := s.regs[token]
	if reg == nil {
		return Registration{}, false
	}
	return *reg, true
}

// Registrations lists issued tokens, newest first.
func (s *CallbackServer) Registrations() []Registration {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Registration, 0, len(s.order))
	for i := len(s.order) - 1; i >= 0; i-- {
		if reg := s.regs[s.order[i]]; reg != nil {
			out = append(out, *reg)
		}
	}
	return out
}

// Received reports whether token has at least one live hit.
func (s *CallbackServer) Received(token string) bool {
	if s == nil || token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hits[token]) > 0
}

// Hits returns the hits for token, newest first.
func (s *CallbackServer) Hits(token string) []Hit {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.hits[token]
	out := make([]Hit, len(src))
	for i := range src {
		out[len(src)-1-i] = src[i]
	}
	return out
}

// AllHits returns every hit, newest first.
func (s *CallbackServer) AllHits() []Hit {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Hit
	for _, token := range s.order {
		out = append(out, s.hits[token]...)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Delete removes every hit for token and reports how many were removed.
func (s *CallbackServer) Delete(token string) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.hits[token])
	delete(s.hits, token)
	return n
}

// Purge drops expired registrations and hits older than the retention window.
// It is safe to call at any time.
func (s *CallbackServer) Purge() {
	if s == nil {
		return
	}
	now := s.cfg.Now()
	cutoff := now.Add(-s.cfg.Retention)
	s.mu.Lock()
	defer s.mu.Unlock()
	for token, reg := range s.regs {
		if reg.Expired(now) {
			delete(s.regs, token)
			delete(s.hits, token)
			continue
		}
		kept := s.hits[token][:0]
		for _, h := range s.hits[token] {
			if h.ReceivedAt.After(cutoff) {
				kept = append(kept, h)
			}
		}
		s.hits[token] = kept
	}
}

// record stores one hit, enforcing token validity and per-IP rate limits. It
// returns the stored hit (with its assigned id and timestamp) so the caller can
// notify the observer outside the lock.
func (s *CallbackServer) record(token, ip string, h Hit) (Registration, Hit, error) {
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	reg := s.regs[token]
	if reg == nil {
		return Registration{}, Hit{}, ErrUnknownToken
	}
	if reg.Expired(now) {
		return Registration{}, Hit{}, ErrTokenExpired
	}
	if s.cfg.RateLimitPerMinute > 0 {
		w := s.rate[ip]
		if w == nil || now.Sub(w.start) >= time.Minute {
			w = &rateWindow{start: now}
			s.rate[ip] = w
		}
		if w.count >= s.cfg.RateLimitPerMinute {
			return Registration{}, Hit{}, errRateLimited
		}
		w.count++
	}
	h.ID = NewToken()
	h.Token = token
	h.ReceivedAt = now
	h.TestID, h.ScanID, h.FindingID, h.Purpose = reg.TestID, reg.ScanID, reg.FindingID, reg.Purpose
	s.hits[token] = append(s.hits[token], h)
	return *reg, h, nil
}

var errRateLimited = errors.New("oob: rate limit exceeded")

// NewToken returns a cryptographically random callback token (256 bits).
func NewToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is unrecoverable for a security token; panic is
		// preferable to issuing a predictable callback identifier.
		panic(fmt.Sprintf("oob: crypto/rand: %v", err))
	}
	return hex.EncodeToString(b[:])
}

// ValidBaseURL reports whether raw is an absolute http(s) URL suitable for a
// callback base. It is used to fail closed on operator misconfiguration.
func ValidBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}
