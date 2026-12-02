package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intel"
)

// The intelligence endpoints wrap the offline analysis layer in intel/: they
// enrich recorded findings with CVE/CVSS/CWE/ATT&CK data, import an OpenAPI
// document as endpoint assets, ingest a Nuclei JSONL export as findings, and
// expose the cross-run engagement memory. None of them contacts a target: the
// only outbound request is the NVD API, and that degrades to the local
// heuristic when it is unreachable or disabled.

// intelEngine lazily builds the enricher and the engagement memory from the
// config file. A failure is remembered: retrying a broken cache path on every
// request would only repeat the same error.
func (s *Server) intelEngine() (*intel.Enricher, *intel.Memory, error) {
	s.intelOnce.Do(func() {
		cfg, err := config.Load()
		if err != nil {
			s.intelErr = fmt.Errorf("load config: %w", err)
			return
		}
		enr, err := intel.NewEnricher(cfg.IntelAPIKey(), cfg.IntelCachePath(), cfg.IntelOffline())
		if err != nil {
			s.intelErr = err
			return
		}
		mem, err := intel.OpenMemory(cfg.IntelMemoryPath())
		if err != nil {
			enr.Close()
			s.intelErr = err
			return
		}
		// Public PoC references are attached to findings that carry a CVE.
		// The mapper reuses the NVD cache and is reference-only: it never
		// downloads or executes PoC code.
		enr.PoC = intel.NewPoCMapper(enr.Cache)
		enr.PoC.Offline = cfg.IntelOffline()
		s.intelEng, s.intelMem = enr, mem
	})
	return s.intelEng, s.intelMem, s.intelErr
}

var cvePattern = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)

// cveFromFinding finds the first CVE id the finding text names. A finding that
// already names a CVE does not need a keyword search.
func cveFromFinding(f *db.DBFinding) string {
	for _, field := range []string{f.Name, f.Summary, f.Evidence, f.VulnClass} {
		if m := cvePattern.FindString(field); m != "" {
			return strings.ToUpper(m)
		}
	}
	return ""
}

// enrichmentInput builds the enricher's input from a findings row.
func enrichmentInput(f *db.DBFinding, keyword string) intel.FindingInput {
	return intel.FindingInput{
		ID: f.ID, VulnClass: f.VulnClass, Name: f.Name, Summary: f.Summary,
		Evidence: f.Evidence, CVE: cveFromFinding(f), Keyword: keyword,
	}
}

// enrichmentRow converts the enricher's result into the stored shape.
func enrichmentRow(findingID int64, e intel.Enrichment) db.FindingEnrichment {
	row := db.FindingEnrichment{
		FindingID: findingID, CVEID: e.CVEID, CVSSScore: e.CVSSScore, CVSSVector: e.CVSSVector,
		Severity: e.Severity, CWE: e.CWE, AttackTactic: e.AttackTactic, AttackTacticID: e.AttackTacticID,
		AttackTechnique: e.AttackTechnique, AttackTechniqueID: e.AttackTechniqueID,
		KillChainStage: e.KillChainStage, Confidence: e.Confidence, State: e.State,
		NVDStatus: e.NVDStatus, Description: e.Description, Note: e.Note, EnrichedAt: e.EnrichedAt,
	}
	for _, r := range e.PoCReferences {
		row.PoCReferences = append(row.PoCReferences, db.PoCRef{
			Source: r.Source, URL: r.URL, Title: r.Title, Description: r.Description,
		})
	}
	return row
}

// enrichFindings handles POST /api/exploration/findings/enrich.
//
//	{ "ids": [1,2], "all": false, "limit": 50, "keyword": "apache log4j" }
//
// Without ids or all it enriches findings that have no enrichment row yet.
func (s *Server) enrichFindings(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		IDs     []int64 `json:"ids"`
		All     bool    `json:"all"`
		Limit   int     `json:"limit"`
		Keyword string  `json:"keyword"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	const maxBatch = 100
	if req.Limit <= 0 {
		req.Limit = 50
	}
	if req.Limit > maxBatch {
		req.Limit = maxBatch
	}

	enr, _, err := s.intelEngine()
	if err != nil {
		writeErr(w, 503, "intelligence layer unavailable: "+err.Error())
		return
	}

	ctx := r.Context()
	var findings []*db.DBFinding
	switch {
	case len(req.IDs) > 0:
		if len(req.IDs) > maxBatch {
			writeErr(w, 400, fmt.Sprintf("at most %d findings per request", maxBatch))
			return
		}
		findings, err = s.m.pg.ListFindingsForExport(db.FindingFilter{}, req.IDs)
	case req.All:
		findings, err = s.m.pg.ListFindingsForExport(db.FindingFilter{}, nil)
		if len(findings) > req.Limit {
			findings = findings[:req.Limit]
		}
	default:
		findings, err = s.m.pg.ListFindingsNeedingEnrichment(ctx, req.Limit)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	type result struct {
		ID       int64   `json:"id"`
		State    string  `json:"state"`
		CVE      string  `json:"cve,omitempty"`
		CVSS     float64 `json:"cvss_score"`
		Severity string  `json:"severity,omitempty"`
		NVD      string  `json:"nvd_status"`
	}
	results := make([]result, 0, len(findings))
	counts := map[string]int{}
	for _, f := range findings {
		e := enr.Enrich(ctx, enrichmentInput(f, req.Keyword))
		if err := s.m.pg.UpsertFindingEnrichment(ctx, enrichmentRow(f.ID, e)); err != nil {
			log.Printf("[intel] store enrichment finding=%d: %v", f.ID, err)
			continue
		}
		counts[e.State]++
		results = append(results, result{ID: f.ID, State: e.State, CVE: e.CVEID, CVSS: e.CVSSScore, Severity: e.Severity, NVD: e.NVDStatus})
	}
	writeJSON(w, 200, map[string]any{"enriched": results, "counts": counts, "total": len(findings)})
}

// findingEnrichment handles GET /api/exploration/findings/{id}/enrichment.
func (s *Server) findingEnrichment(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := s.m.pg.FindingEnrichmentByIDs(r.Context(), []int64{id})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if e, ok := rows[id]; ok {
		writeJSON(w, 200, e)
		return
	}
	writeJSON(w, 200, map[string]any{"finding_id": id, "state": "", "note": "not enriched yet"})
}

// intelStatus handles GET /api/intel/status.
func (s *Server) intelStatus(w http.ResponseWriter, r *http.Request) {
	cfg, err := config.Load()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := map[string]any{
		"offline":     cfg.IntelOffline(),
		"cache_path":  cfg.IntelCachePath(),
		"memory_path": cfg.IntelMemoryPath(),
		"has_nvd_key": cfg.IntelAPIKey() != "",
	}
	if enr, mem, err := s.intelEngine(); err == nil {
		if n, err := enr.Cache.Count(r.Context()); err == nil {
			out["cached_cves"] = n
		}
		if sessions, err := mem.Sessions(r.Context()); err == nil {
			out["memory_sessions"] = sessions
		}
	} else {
		out["error"] = err.Error()
	}
	writeJSON(w, 200, out)
}

// importOpenAPI handles POST /api/intel/openapi.
//
//	{ "spec": "/path/to/openapi.yaml", "content": "<raw spec>", "task_id": 4, "import": true }
//
// Exactly one of spec/content is required. With import=true and a task id the
// endpoints are registered as endpoint assets in the task's asset graph so the
// planner can see them; without it the parsed inventory is returned for review.
func (s *Server) importOpenAPI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Spec    string `json:"spec"`
		Content string `json:"content"`
		TaskID  int64  `json:"task_id"`
		Import  bool   `json:"import"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	var (
		spec *intel.Spec
		err  error
	)
	switch {
	case strings.TrimSpace(req.Content) != "":
		spec, err = intel.ParseSpec([]byte(req.Content))
	case strings.TrimSpace(req.Spec) != "":
		spec, err = intel.LoadSpec(r.Context(), strings.TrimSpace(req.Spec))
	default:
		writeErr(w, 400, "provide spec (a file path or URL) or content (the raw document)")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	imported := 0
	var importErrs []string
	if req.Import {
		as := s.assetStore()
		if as == nil {
			writeErr(w, 503, "database unavailable")
			return
		}
		for _, ep := range spec.Endpoints {
			rawURL := spec.BaseURL + ep.Path
			params := make([]map[string]any, 0, len(ep.Params))
			for _, p := range ep.Params {
				params = append(params, map[string]any{
					"name": p.Name, "in": p.In, "required": p.Required, "type": p.Type,
				})
			}
			id, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: rawURL, Method: ep.Method, Params: params, TaskID: req.TaskID})
			if err != nil {
				importErrs = append(importErrs, ep.Method+" "+ep.Path+": "+err.Error())
				continue
			}
			if req.TaskID > 0 {
				_ = as.SetTaskAssetSource(req.TaskID, id, "openapi", "imported from "+nzString(spec.Source, "an OpenAPI document"), nil)
			}
			imported++
		}
	}
	writeJSON(w, 200, map[string]any{
		"spec": spec, "targets": spec.Targets(), "imported": imported, "import_errors": importErrs,
	})
}

// importNuclei handles POST /api/intel/nuclei.
//
//	{ "content": "<jsonl>", "path": "/path/out.jsonl", "task_id": 4, "enrich": true }
//
// Each hit becomes a findings row, then is enriched like any other finding.
// ARTEX does not run Nuclei here: the operator runs the scanner under their own
// authorization and imports the output.
func (s *Server) importNuclei(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Content string `json:"content"`
		Path    string `json:"path"`
		TaskID  int64  `json:"task_id"`
		Enrich  bool   `json:"enrich"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	var reader *strings.Reader
	switch {
	case strings.TrimSpace(req.Content) != "":
		reader = strings.NewReader(req.Content)
	case strings.TrimSpace(req.Path) != "":
		data, err := os.ReadFile(req.Path)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		reader = strings.NewReader(string(data))
	default:
		writeErr(w, 400, "provide content (the JSONL export) or path")
		return
	}
	hits, err := intel.ParseNucleiJSON(reader)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	enr, _, enrErr := s.intelEngine()
	ctx := r.Context()
	type created struct {
		FindingID int64   `json:"finding_id"`
		Template  string  `json:"template_id"`
		Severity  string  `json:"severity"`
		CVE       string  `json:"cve,omitempty"`
		CVSS      float64 `json:"cvss_score"`
		State     string  `json:"state,omitempty"`
	}
	out := make([]created, 0, len(hits))
	for _, h := range hits {
		class := intel.VulnClassForNuclei(h)
		severity := intel.ARTEXSeverity(h.Severity)
		summary := strings.TrimSpace(h.Description)
		if summary == "" {
			summary = fmt.Sprintf("Nuclei template %s matched %s", h.TemplateID, h.MatchedAt)
		} else {
			summary = fmt.Sprintf("%s (matched %s)", summary, h.MatchedAt)
		}
		name := h.Name
		if name == "" {
			name = h.TemplateID
		}
		id, err := s.m.pg.AddFinding(req.TaskID, 0, class, name, severity, summary, intel.EvidenceForNuclei(h), "nuclei", nil)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		c := created{FindingID: id, Template: h.TemplateID, Severity: severity, CVE: h.CVE}
		if req.Enrich && enrErr == nil {
			in := intel.FindingInput{ID: id, VulnClass: class, Name: name, Summary: summary, Evidence: intel.EvidenceForNuclei(h), CVE: h.CVE, CPE: ""}
			e := enr.Enrich(ctx, in)
			if err := s.m.pg.UpsertFindingEnrichment(ctx, enrichmentRow(id, e)); err == nil {
				c.CVSS, c.State = e.CVSSScore, e.State
			}
		} else if h.CVSSScore > 0 {
			c.CVSS = h.CVSSScore
		}
		out = append(out, c)
	}
	writeJSON(w, 200, map[string]any{"imported": len(out), "findings": out})
}

// intelMemory handles GET /api/intel/memory?session=...&kind=...
func (s *Server) intelMemory(w http.ResponseWriter, r *http.Request) {
	_, mem, err := s.intelEngine()
	if err != nil {
		writeErr(w, 503, "engagement memory unavailable: "+err.Error())
		return
	}
	ctx := r.Context()
	session := strings.TrimSpace(r.URL.Query().Get("session"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if session == "" {
		sessions, err := mem.Sessions(ctx)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"sessions": sessions})
		return
	}
	if kind == "" {
		var all []intel.MemoryEntry
		for _, k := range []string{intel.MemSubdomain, intel.MemPort, intel.MemCredential, intel.MemVuln, intel.MemAttempt} {
			entries, err := mem.List(ctx, session, k)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			all = append(all, entries...)
		}
		writeJSON(w, 200, map[string]any{"session": session, "entries": all})
		return
	}
	entries, err := mem.List(ctx, session, kind)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"session": session, "kind": kind, "entries": entries})
}

// recordMemory handles POST /api/intel/memory: it records one fact in the
// engagement memory so a later run can avoid repeating confirmed work.
func (s *Server) recordMemory(w http.ResponseWriter, r *http.Request) {
	_, mem, err := s.intelEngine()
	if err != nil {
		writeErr(w, 503, "engagement memory unavailable: "+err.Error())
		return
	}
	var req struct {
		Session string `json:"session"`
		Kind    string `json:"kind"`
		Key     string `json:"key"`
		Value   string `json:"value"`
		Source  string `json:"source"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if err := mem.Put(r.Context(), intel.MemoryEntry{
		Session: req.Session, Kind: req.Kind, Key: req.Key, Value: req.Value, Source: req.Source,
	}); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// enrichmentForFindings loads enrichment for a batch of findings, returning an
// empty map (never nil) when the database is unavailable. Used by the export
// handlers.
func (s *Server) enrichmentForFindings(ctx context.Context, ids []int64) map[int64]db.FindingEnrichment {
	if s.m == nil || s.m.pg == nil || len(ids) == 0 {
		return map[int64]db.FindingEnrichment{}
	}
	rows, err := s.m.pg.FindingEnrichmentByIDs(ctx, ids)
	if err != nil {
		log.Printf("[intel] load enrichment: %v", err)
		return map[int64]db.FindingEnrichment{}
	}
	return rows
}

// enrichmentForNodes loads enrichment for exploration finding nodes by mapping
// node id -> standalone finding id through the quality rows.
func (s *Server) enrichmentForNodes(ctx context.Context, quality map[int64]db.FindingQuality) map[int64]db.FindingEnrichment {
	out := map[int64]db.FindingEnrichment{}
	if s.m == nil || s.m.pg == nil || len(quality) == 0 {
		return out
	}
	ids := make([]int64, 0, len(quality))
	for _, q := range quality {
		if q.ID > 0 {
			ids = append(ids, q.ID)
		}
	}
	byFinding := s.enrichmentForFindings(ctx, ids)
	for nodeID, q := range quality {
		if e, ok := byFinding[q.ID]; ok {
			out[nodeID] = e
		}
	}
	return out
}

// nzString returns s when non-empty, otherwise fallback.
func nzString(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// intelPDFFilename is the dated filename the PDF exports use.
func intelPDFFilename(prefix string, now time.Time) string {
	return prefix + "-" + now.Format("20060102-150405") + ".pdf"
}

// writePDF sends a generated PDF as a download.
func writePDF(w http.ResponseWriter, filename string, body []byte) {
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

// findingIDs collects the ids of a findings batch.
func findingIDs(fs []*db.DBFinding) []int64 {
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	return ids
}

// assetCountsOf counts resolved assets by type for the PDF scope section.
func assetCountsOf(assets map[int64]*db.Asset) map[string]int {
	counts := map[string]int{}
	for _, a := range assets {
		if a != nil && a.Type != "" {
			counts[a.Type]++
		}
	}
	return counts
}
