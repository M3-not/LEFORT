package oob

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Handler returns the HTTP handler serving both the open capture endpoint and
// the authenticated retrieval API.
func (s *CallbackServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "base_url": s.cfg.BaseURL})
	})
	mux.HandleFunc("GET /api/hits", s.auth(s.listHits))
	mux.HandleFunc("GET /api/hits/{token}", s.auth(s.getHits))
	mux.HandleFunc("DELETE /api/hits/{token}", s.auth(s.deleteHits))
	mux.HandleFunc("GET /api/registrations", s.auth(s.listRegistrations))
	mux.HandleFunc("/", s.capture)
	return mux
}

// Serve starts an HTTP server on addr. The caller owns Shutdown.
func (s *CallbackServer) Serve(addr string) (*http.Server, error) {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() { _ = srv.Serve(ln) }()
	return srv, nil
}

func (s *CallbackServer) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.APIToken == "" {
			writeErr(w, http.StatusServiceUnavailable, "OOB API is disabled: no API token configured")
			return
		}
		got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if got == "" {
			got = strings.TrimSpace(r.Header.Get("X-OOB-Token"))
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.APIToken)) != 1 {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		h(w, r)
	}
}

func (s *CallbackServer) capture(w http.ResponseWriter, r *http.Request) {
	// Purge after the lookup: an expired token must answer 410, not 404.
	defer s.Purge()
	path := strings.TrimPrefix(r.URL.Path, "/")
	path = strings.TrimPrefix(path, "c/")
	token := path
	if i := strings.IndexByte(token, '/'); i >= 0 {
		token = token[:i]
	}
	if token == "" {
		writeErr(w, http.StatusNotFound, "missing callback token")
		return
	}
	body, truncated, err := readLimited(r.Body, s.cfg.MaxBodyBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "cannot read callback body")
		return
	}
	headers := make(map[string][]string, len(r.Header))
	for k, v := range r.Header {
		headers[k] = append([]string(nil), v...)
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" && len(body) > 0 {
		ct = http.DetectContentType(body)
	}
	cid := strings.TrimSpace(r.Header.Get("X-Correlation-ID"))
	if cid == "" {
		cid = strings.TrimSpace(r.URL.Query().Get("cid"))
	}
	if cid == "" {
		cid = token
	}
	reg, stored, err := s.record(token, clientIP(r), Hit{
		SourceIP:      clientIP(r),
		Method:        r.Method,
		Path:          r.URL.Path,
		Query:         r.URL.RawQuery,
		Headers:       headers,
		Body:          body,
		BodyTruncated: truncated,
		ContentType:   ct,
		CorrelationID: cid,
	})
	switch {
	case errors.Is(err, ErrUnknownToken):
		writeErr(w, http.StatusNotFound, "unknown callback token")
		return
	case errors.Is(err, ErrTokenExpired):
		writeErr(w, http.StatusGone, "callback token expired")
		return
	case errors.Is(err, errRateLimited):
		writeErr(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "cannot record callback")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
	// Notify after the response is written and the server lock is released, so
	// a slow observer (a DB write) never blocks the capture path or deadlocks.
	s.notifyHit(reg, stored)
}

func (s *CallbackServer) listHits(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"hits": s.AllHits()})
}

func (s *CallbackServer) getHits(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	reg, ok := s.Registration(token)
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown callback token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"registration": reg, "hits": s.Hits(token)})
}

func (s *CallbackServer) deleteHits(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	n := s.Delete(token)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

func (s *CallbackServer) listRegistrations(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"registrations": s.Registrations()})
}

func readLimited(r io.Reader, limit int64) ([]byte, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	lr := io.LimitReader(r, limit+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > limit {
		return b[:limit], true, nil
	}
	return b, false, nil
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
