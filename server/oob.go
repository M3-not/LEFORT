package server

import (
	"net/http"

	"github.com/M3-not/lefort/oob"
)

// oobConfig describes the callback receiver to the UI. The base URL is the
// operator-configured external address; when empty, OOB-dependent tests are
// blocked and the UI says so.
func (s *Server) oobConfig(w http.ResponseWriter, r *http.Request) {
	srv := s.m.OOB()
	if srv == nil {
		writeErr(w, http.StatusServiceUnavailable, "OOB receiver is not available")
		return
	}
	cfg := srv.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"base_url":           cfg.BaseURL,
		"configured":         oob.ValidBaseURL(cfg.BaseURL),
		"listen_addr":        cfg.ListenAddr,
		"max_body_bytes":     cfg.MaxBodyBytes,
		"token_ttl_seconds":  int64(cfg.TokenTTL.Seconds()),
		"retention_seconds":  int64(cfg.Retention.Seconds()),
		"rate_limit_per_min": cfg.RateLimitPerMinute,
	})
}

func (s *Server) oobListHits(w http.ResponseWriter, r *http.Request) {
	srv := s.m.OOB()
	if srv == nil {
		writeErr(w, http.StatusServiceUnavailable, "OOB receiver is not available")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": srv.AllHits()})
}

func (s *Server) oobGetHits(w http.ResponseWriter, r *http.Request) {
	srv := s.m.OOB()
	if srv == nil {
		writeErr(w, http.StatusServiceUnavailable, "OOB receiver is not available")
		return
	}
	token := r.PathValue("token")
	reg, ok := srv.Registration(token)
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown callback token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"registration": reg, "hits": srv.Hits(token)})
}

func (s *Server) oobDeleteHits(w http.ResponseWriter, r *http.Request) {
	srv := s.m.OOB()
	if srv == nil {
		writeErr(w, http.StatusServiceUnavailable, "OOB receiver is not available")
		return
	}
	n := srv.Delete(r.PathValue("token"))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

func (s *Server) oobListRegistrations(w http.ResponseWriter, r *http.Request) {
	srv := s.m.OOB()
	if srv == nil {
		writeErr(w, http.StatusServiceUnavailable, "OOB receiver is not available")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"registrations": srv.Registrations()})
}
