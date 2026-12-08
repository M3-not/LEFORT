package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/M3-not/marvia/db"
	"github.com/M3-not/marvia/dedup"
	"github.com/M3-not/marvia/diff"
)

// tasksDiff compares the findings of two runs and classifies each finding as
// new, fixed, regressed or unchanged. It reuses the same dedup + diff engine as
// `marvia-intel diff`, so the CLI and the web UI produce identical results.
//
// GET /api/tasks/diff?base=<id>&compare=<id>[&format=json|sarif]
func (s *Server) tasksDiff(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	baseID := strings.TrimSpace(q.Get("base"))
	compareID := strings.TrimSpace(q.Get("compare"))
	if baseID == "" || compareID == "" {
		writeErr(w, http.StatusBadRequest, "base and compare task ids are required")
		return
	}
	base, err := s.diffFindings(baseID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load baseline findings: "+err.Error())
		return
	}
	current, err := s.diffFindings(compareID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load current findings: "+err.Error())
		return
	}
	rep := diff.Compare(base, current, dedup.DefaultOptions(), nil)
	rep.Baseline = baseID
	rep.Current = compareID

	switch strings.ToLower(strings.TrimSpace(q.Get("format"))) {
	case "sarif":
		data, err := diff.SARIF(rep)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "sarif: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	case "", "json":
		writeJSON(w, http.StatusOK, rep)
	default:
		writeErr(w, http.StatusBadRequest, "bad format: "+q.Get("format"))
	}
}

// diffFindings loads a run's findings and converts them to the dedup view the
// diff engine consumes. A non-numeric id yields an empty set rather than an
// error so the endpoint stays a pure read.
func (s *Server) diffFindings(taskID string) ([]dedup.Finding, error) {
	if _, err := strconv.ParseInt(taskID, 10, 64); err != nil {
		return nil, nil
	}
	fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: taskID}, nil)
	if err != nil {
		return nil, err
	}
	out := make([]dedup.Finding, 0, len(fs))
	for _, f := range fs {
		out = append(out, dedup.FromDBFinding(f))
	}
	return out, nil
}
