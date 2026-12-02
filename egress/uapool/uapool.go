// Package uapool is a standalone user-agent rotation module. It is deliberately
// decoupled from the egress governor's off switch: callers apply it to their own
// HTTP clients, browser contexts and scanner invocations regardless of whether
// pacing is enabled.
package uapool

import (
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
)

// Strategy is the rotation strategy.
type Strategy int

const (
	// PerRequest rotates on every call.
	PerRequest Strategy = iota
	// PerHostSession keeps one UA per host (or host+session) while sticky.
	PerHostSession
	// Weighted picks entries in proportion to their weight.
	Weighted
)

// ParseStrategy maps a config string onto a Strategy. Unknown values default to
// PerRequest.
func ParseStrategy(s string) Strategy {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "per_host_session", "per-host-session", "host", "sticky":
		return PerHostSession
	case "weighted":
		return Weighted
	default:
		return PerRequest
	}
}

// Entry is one user-agent with an optional weight (Weighted strategy).
type Entry struct {
	UA     string
	Weight int
}

// DefaultEntries is a realistic modern browser/OS matrix.
func DefaultEntries() []Entry {
	return []Entry{
		{UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", Weight: 5},
		{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", Weight: 3},
		{UA: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", Weight: 2},
		{UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", Weight: 2},
		{UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", Weight: 2},
	}
}

// EntriesFromStrings builds a pool from plain UA strings (custom config entries).
func EntriesFromStrings(uas []string) []Entry {
	var out []Entry
	for _, ua := range uas {
		if ua = strings.TrimSpace(ua); ua != "" {
			out = append(out, Entry{UA: ua, Weight: 1})
		}
	}
	return out
}

// Pool rotates user agents. It is safe for concurrent use.
type Pool struct {
	entries  []Entry
	strategy Strategy
	sticky   bool
	total    int

	mu      sync.Mutex
	counter uint64
	stickyM map[string]string
}

// New builds a pool. Empty entries fall back to DefaultEntries.
func New(entries []Entry, strategy Strategy, sticky bool) *Pool {
	var clean []Entry
	total := 0
	for _, e := range entries {
		if strings.TrimSpace(e.UA) == "" {
			continue
		}
		if e.Weight <= 0 {
			e.Weight = 1
		}
		clean = append(clean, e)
		total += e.Weight
	}
	if len(clean) == 0 {
		clean = DefaultEntries()
		for _, e := range clean {
			total += e.Weight
		}
	}
	return &Pool{entries: clean, strategy: strategy, sticky: sticky, total: total, stickyM: map[string]string{}}
}

// Len returns the number of entries.
func (p *Pool) Len() int { return len(p.entries) }

// For returns a UA for host. With sticky set, the host keeps its UA.
func (p *Pool) For(host string) string { return p.ForSession(host, "") }

// ForSession returns a UA for a logical scan session. session may be empty.
func (p *Pool) ForSession(host, session string) string {
	if p == nil || len(p.entries) == 0 {
		return ""
	}
	key := strings.ToLower(strings.TrimSpace(host))
	if session != "" {
		key += "|" + session
	}
	if p.sticky || p.strategy == PerHostSession {
		p.mu.Lock()
		if ua, ok := p.stickyM[key]; ok {
			p.mu.Unlock()
			return ua
		}
		ua := p.pickLocked()
		p.stickyM[key] = ua
		p.mu.Unlock()
		return ua
	}
	return p.pick()
}

func (p *Pool) pick() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pickLocked()
}

func (p *Pool) pickLocked() string {
	switch p.strategy {
	case Weighted:
		n := rand.IntN(p.total)
		for _, e := range p.entries {
			n -= e.Weight
			if n < 0 {
				return e.UA
			}
		}
		return p.entries[len(p.entries)-1].UA
	default:
		i := int(p.counter % uint64(len(p.entries)))
		p.counter++
		return p.entries[i].UA
	}
}

// Apply sets the User-Agent header when the request has none.
func (p *Pool) Apply(req *http.Request) {
	if req == nil || req.Header.Get("User-Agent") != "" {
		return
	}
	host := ""
	if req.URL != nil {
		host = req.URL.Hostname()
	}
	if ua := p.For(host); ua != "" {
		req.Header.Set("User-Agent", ua)
	}
}

// ApplySession is Apply with an explicit logical session key.
func (p *Pool) ApplySession(req *http.Request, session string) {
	if req == nil || req.Header.Get("User-Agent") != "" {
		return
	}
	host := ""
	if req.URL != nil {
		host = req.URL.Hostname()
	}
	if ua := p.ForSession(host, session); ua != "" {
		req.Header.Set("User-Agent", ua)
	}
}
