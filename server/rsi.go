package server

import (
	"log"
	"net/http"
)

// rsiModeDescription explains, in operator-facing terms, what the current RSI
// mode does. The UI shows this verbatim so the page never implies more feedback
// than the loop actually provides.
func rsiModeDescription(mode string) string {
	switch mode {
	case "shadow":
		return "Shadow mode: lessons are selected for each task and usage is logged, " +
			"but nothing is added to prompts. Measurement only — the loop does not change planning."
	case "inject":
		return "Inject mode: selected lessons are appended to the planner and worker prompts. " +
			"This is the only mode that feeds back into planning; each injection is recorded on the scan timeline."
	default:
		return "Off: no lessons are selected, logged, or injected. Lessons are still extracted " +
			"from closed tasks so the library stays current, but the loop does not change planning."
	}
}

// rsiStatus returns the current RSI lesson-library state for the status page:
// the shadow-mode switch, aggregate counts, recent lessons and recent usage.
// Read-only; it never extracts or mutates lessons.
func (s *Server) rsiStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	stats, err := s.m.PG().RSIStats(ctx)
	if err != nil {
		log.Printf("[rsi] stats query failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "rsi stats query failed")
		return
	}
	lessons, err := s.m.PG().ListLessons(ctx, 25)
	if err != nil {
		log.Printf("[rsi] lesson list failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "rsi lesson query failed")
		return
	}
	usage, err := s.m.PG().RecentLessonUsage(ctx, 25)
	if err != nil {
		log.Printf("[rsi] usage query failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "rsi usage query failed")
		return
	}
	mode := rsiLessonsMode()
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":             mode,
		"measurement_only": mode != "inject",
		"inject_active":    mode == "inject",
		"description":      rsiModeDescription(mode),
		"stats":            stats,
		"recent_lessons":   lessons,
		"recent_usage":     usage,
	})
}
