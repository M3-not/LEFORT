package auth

import (
	"net/http"
	"strings"
	"sync"
)

// Session is one captured authentication token.
type Session struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain,omitempty"`
	Path   string `json:"path,omitempty"`
}

// SessionFixation captures session tokens from proxied responses and replays
// them on later requests. It is safe for concurrent use.
type SessionFixation struct {
	mu       sync.RWMutex
	sessions map[string][]Session // host -> tokens
}

// NewSessionFixation builds an empty session store.
func NewSessionFixation() *SessionFixation {
	return &SessionFixation{sessions: map[string][]Session{}}
}

// Capture records every cookie and Authorization header of req for host.
func (s *SessionFixation) Capture(host string, req *http.Request) {
	if s == nil || req == nil {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	var got []Session
	for _, c := range req.Cookies() {
		got = append(got, Session{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path})
	}
	if v := req.Header.Get("Authorization"); v != "" {
		got = append(got, Session{Name: "Authorization", Value: v})
	}
	if len(got) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing := s.sessions[host]
	for _, g := range got {
		replaced := false
		for i := range existing {
			if existing[i].Name == g.Name {
				existing[i] = g
				replaced = true
				break
			}
		}
		if !replaced {
			existing = append(existing, g)
		}
	}
	s.sessions[host] = existing
}

// Replay applies the stored tokens for host to req.
func (s *SessionFixation) Replay(host string, req *http.Request) {
	if s == nil || req == nil {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	s.mu.RLock()
	list := append([]Session(nil), s.sessions[host]...)
	s.mu.RUnlock()
	for _, tok := range list {
		if tok.Name == "Authorization" {
			req.Header.Set("Authorization", tok.Value)
			continue
		}
		req.AddCookie(&http.Cookie{Name: tok.Name, Value: tok.Value, Domain: tok.Domain, Path: tok.Path})
	}
}

// Tokens returns the captured tokens for host.
func (s *SessionFixation) Tokens(host string) []Session {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Session(nil), s.sessions[strings.ToLower(strings.TrimSpace(host))]...)
}
