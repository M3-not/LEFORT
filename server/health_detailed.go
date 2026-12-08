package server

import (
	"context"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/M3-not/marvia/oob"
)

// serverStart is the process start time, used to report uptime. It is set once
// at package init and never mutated, so it is safe to read concurrently.
var serverStart = time.Now()

// dbMode reports the active database mode. Portable Mode sets
// LEFORT_DB_MODE=portable-embedded when it starts the embedded PostgreSQL; any
// other value (or none) means an externally configured database.
func dbMode() string {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("LEFORT_DB_MODE")), "portable-embedded") {
		return "portable-embedded"
	}
	return "external"
}

// healthDetailed is the authenticated System → Health payload. It reports the
// live state of each subsystem without failing the whole request when one is
// degraded: the UI renders a per-subsystem badge from these fields.
//
// GET /api/health stays unauthenticated and fast; this endpoint is separate on
// purpose and lives behind the normal JWT middleware.
func (s *Server) healthDetailed(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out := map[string]any{
		"ok":         true,
		"runtime":    s.runtimeHealth(),
		"database":   s.databaseHealth(ctx),
		"proxy":      s.proxyHealth(ctx),
		"oob":        s.oobHealth(),
		"llm_pool":   s.llmPoolHealth(),
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) runtimeHealth() map[string]any {
	active, queued := 0, 0
	if s.m != nil {
		for _, t := range s.m.List() {
			st := t.lifecycleSnapshot()
			if st.Queued {
				queued++
				continue
			}
			if !isTerminalStatus(st.Status) {
				active++
			}
		}
	}
	workers := 0
	if s.m != nil {
		workers = s.m.Workers()
	}
	return map[string]any{
		"version":        BuildVersion,
		"build":          currentBuildInfo(BuildVersion, BuildCommit),
		"go_version":     runtime.Version(),
		"uptime_seconds": int64(time.Since(serverStart).Seconds()),
		"active_tasks":   active,
		"queued_tasks":   queued,
		"workers":        workers,
		"rsi_mode":       rsiLessonsMode(),
	}
}

func (s *Server) databaseHealth(ctx context.Context) map[string]any {
	info := map[string]any{"mode": dbMode(), "connected": false}
	if s.m == nil || s.m.pg == nil {
		info["error"] = "postgres is not configured"
		return info
	}
	start := time.Now()
	if err := s.m.pg.PingContext(ctx); err != nil {
		info["error"] = err.Error()
		return info
	}
	info["connected"] = true
	info["ping_ms"] = float64(time.Since(start).Microseconds()) / 1000.0
	if count, latest, err := s.m.pg.MigrationStatus(ctx); err == nil {
		info["migrations_applied"] = count
		info["latest_migration"] = latest
	} else {
		info["migration_error"] = err.Error()
	}
	return info
}

func (s *Server) proxyHealth(ctx context.Context) map[string]any {
	info := map[string]any{"running": false}
	if s.m == nil {
		return info
	}
	tr := s.m.Traffic()
	if tr == nil {
		info["error"] = "traffic recording is disabled"
		return info
	}
	info["listen_addr"] = tr.Addr()
	info["proxy_addr"] = tr.ProxyAddr()
	info["running"] = tr.Healthy(ctx)
	info["index_size_bytes"] = tr.IndexSize()
	if n, err := tr.Count(); err == nil {
		info["exchanges"] = n
	}
	return info
}

func (s *Server) oobHealth() map[string]any {
	info := map[string]any{"running": false, "fail_closed": true}
	if s.m == nil {
		return info
	}
	srv := s.m.OOB()
	if srv == nil {
		info["error"] = "OOB receiver is not available"
		return info
	}
	cfg := srv.Config()
	configured := oob.ValidBaseURL(cfg.BaseURL)
	info["listen_addr"] = cfg.ListenAddr
	info["base_url"] = cfg.BaseURL
	info["configured"] = configured
	info["fail_closed"] = !configured
	info["running"] = true // the in-process receiver is always constructed
	info["registrations"] = len(srv.Registrations())
	info["hits"] = len(srv.AllHits())
	return info
}

func (s *Server) llmPoolHealth() map[string]any {
	status := map[string]any{}
	if s.llmHealth != nil {
		status = s.llmPoolStatus()
	}
	providers := 0
	defaultProfile := ""
	if chain, ok := status["chain"].([]LLMPoolMemberStatus); ok {
		providers = len(chain)
		for _, m := range chain {
			if m.Active {
				defaultProfile = m.Name
				break
			}
		}
	}
	status["provider_count"] = providers
	status["default_profile"] = defaultProfile
	return status
}
