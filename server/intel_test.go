package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/M3-not/marvia/db"
)

// intelRequest builds a JSON request for a handler called directly.
func intelRequest(t *testing.T, method, target string, body any) *http.Request {
	t.Helper()
	var r *http.Request
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = httptest.NewRequest(method, target, bytes.NewReader(b))
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	return r
}

const testOpenAPI = `{"openapi":"3.0.0","info":{"title":"T","version":"1"},
 "servers":[{"url":"https://api.test"}],
 "paths":{"/users/{id}":{"get":{"operationId":"getUser","parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]}}}}`

func TestImportOpenAPIWithoutImport(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.importOpenAPI(rec, intelRequest(t, "POST", "/api/intel/openapi", map[string]any{"content": testOpenAPI}))
	if rec.Code != 200 {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Spec struct {
			Endpoints []struct {
				Method string `json:"method"`
				Path   string `json:"path"`
			} `json:"endpoints"`
		} `json:"spec"`
		Targets []string `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Spec.Endpoints) != 1 || out.Spec.Endpoints[0].Method != "GET" {
		t.Errorf("endpoints = %+v", out.Spec.Endpoints)
	}
	if len(out.Targets) != 1 || out.Targets[0] != "GET https://api.test/users/{id}" {
		t.Errorf("targets = %v", out.Targets)
	}
}

func TestImportOpenAPIRejectsBadInput(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		name string
		body any
		want int
	}{
		{"no source", map[string]any{}, 400},
		{"not a spec", map[string]any{"content": `{"hello":"world"}`}, 400},
		{"missing file", map[string]any{"spec": filepath.Join(t.TempDir(), "nope.yaml")}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.importOpenAPI(rec, intelRequest(t, "POST", "/api/intel/openapi", tc.body))
			if rec.Code != tc.want {
				t.Errorf("status = %d, want %d (%s)", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestImportOpenAPIFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.json")
	if err := os.WriteFile(path, []byte(testOpenAPI), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{}
	rec := httptest.NewRecorder()
	s.importOpenAPI(rec, intelRequest(t, "POST", "/api/intel/openapi", map[string]any{"spec": path}))
	if rec.Code != 200 {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestImportNucleiWithoutDatabase(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.importNuclei(rec, intelRequest(t, "POST", "/api/intel/nuclei", map[string]any{"content": "{}"}))
	if rec.Code != 503 {
		t.Errorf("status = %d, want 503 without a database", rec.Code)
	}
}

func TestEnrichFindingsWithoutDatabase(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.enrichFindings(rec, intelRequest(t, "POST", "/api/exploration/findings/enrich", map[string]any{"all": true}))
	if rec.Code != 503 {
		t.Errorf("status = %d, want 503 without a database", rec.Code)
	}
}

func TestIntelStatusUsesConfiguredPaths(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LEFORT_INTEL_CACHE", filepath.Join(dir, "cache.sqlite"))
	t.Setenv("LEFORT_INTEL_MEMORY", filepath.Join(dir, "memory.sqlite"))
	t.Setenv("LEFORT_INTEL_OFFLINE", "1")
	s := &Server{}
	rec := httptest.NewRecorder()
	s.intelStatus(rec, intelRequest(t, "GET", "/api/intel/status", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["offline"] != true {
		t.Errorf("offline = %v, want true", out["offline"])
	}
	if out["cache_path"] != filepath.Join(dir, "cache.sqlite") {
		t.Errorf("cache_path = %v", out["cache_path"])
	}
	if _, ok := out["error"]; ok {
		t.Errorf("status reported an error: %v", out["error"])
	}
}

func TestCVEFindingExtraction(t *testing.T) {
	for _, tc := range []struct {
		f    *db.DBFinding
		want string
	}{
		{&db.DBFinding{Name: "Log4Shell"}, ""},
		{&db.DBFinding{Summary: "affects cve-2021-44228 on the gateway"}, "CVE-2021-44228"},
		{&db.DBFinding{Evidence: "CVE-2020-1234\nCVE-2021-44228"}, "CVE-2020-1234"},
	} {
		if got := cveFromFinding(tc.f); got != tc.want {
			t.Errorf("cveFromFinding(%+v) = %q, want %q", tc.f, got, tc.want)
		}
	}
}

// TestEnrichFindingsPG exercises enrichment end to end against PostgreSQL:
// a finding is created, enriched offline (heuristic only), then read back.
func TestEnrichFindingsPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	dir := t.TempDir()
	t.Setenv("LEFORT_INTEL_CACHE", filepath.Join(dir, "cache.sqlite"))
	t.Setenv("LEFORT_INTEL_MEMORY", filepath.Join(dir, "memory.sqlite"))
	t.Setenv("LEFORT_INTEL_OFFLINE", "1")

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, dir, dir, dir)
	defer stopTestServer(t, s, cancel)

	id, err := m.pg.AddFinding(0, 0, "sql_injection", "SQL injection in login", "high",
		"An unauthenticated remote attacker can read the users table.", "curl ...", "test", nil)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.enrichFindings(rec, intelRequest(t, "POST", "/api/exploration/findings/enrich", map[string]any{"ids": []int64{id}}))
	if rec.Code != 200 {
		t.Fatalf("enrich status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Enriched []struct {
			ID    int64   `json:"id"`
			State string  `json:"state"`
			CVSS  float64 `json:"cvss_score"`
			NVD   string  `json:"nvd_status"`
		} `json:"enriched"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Enriched) != 1 || out.Enriched[0].State != "heuristic" {
		t.Fatalf("enrichment = %+v", out.Enriched)
	}
	if out.Enriched[0].CVSS < 8 {
		t.Errorf("heuristic CVSS = %.1f, want the SQLi vector", out.Enriched[0].CVSS)
	}
	if out.Enriched[0].NVD != "no-cve" {
		t.Errorf("nvd status = %q, want no-cve (the finding names no CVE)", out.Enriched[0].NVD)
	}

	rows, err := m.pg.FindingEnrichmentByIDs(ctx, []int64{id})
	if err != nil {
		t.Fatal(err)
	}
	e, ok := rows[id]
	if !ok || e.AttackTechniqueID != "T1190" || e.CWE != "89" {
		t.Errorf("stored enrichment = %+v", e)
	}

	// The dedicated endpoint returns the same row.
	rec = httptest.NewRecorder()
	idStr := strconv.FormatInt(id, 10)
	req := httptest.NewRequest("GET", "/api/exploration/findings/"+idStr+"/enrichment", nil)
	req.SetPathValue("id", idStr)
	s.findingEnrichment(rec, req)
	if rec.Code != 200 {
		t.Fatalf("enrichment GET status = %d", rec.Code)
	}
}

// newIntelPGServer builds a server backed by PostgreSQL and points the intel
// cache/memory at a temp dir, so the PG-gated import tests never touch the
// operator's files. It skips when no database is reachable.
func newIntelPGServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		m.Close()
		db.SkipNoPG(t)
	}
	dir := t.TempDir()
	t.Setenv("LEFORT_INTEL_CACHE", filepath.Join(dir, "cache.sqlite"))
	t.Setenv("LEFORT_INTEL_MEMORY", filepath.Join(dir, "memory.sqlite"))
	t.Setenv("LEFORT_INTEL_OFFLINE", "1")
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, dir, dir, dir)
	t.Cleanup(func() {
		stopTestServer(t, s, cancel)
		m.Close()
	})
	return s
}

// TestImportOpenAPIPG imports a spec into the asset graph and checks that the
// endpoint was stored.
func TestImportOpenAPIPG(t *testing.T) {
	s := newIntelPGServer(t)
	rec := httptest.NewRecorder()
	s.importOpenAPI(rec, intelRequest(t, "POST", "/api/intel/openapi", map[string]any{
		"content": testOpenAPI,
		"import":  true,
	}))
	if rec.Code != 200 {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Imported     int      `json:"imported"`
		ImportErrors []string `json:"import_errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Imported != 1 || len(out.ImportErrors) != 0 {
		t.Fatalf("imported = %d, errors = %v", out.Imported, out.ImportErrors)
	}
}

// TestImportNucleiPG ingests one Nuclei JSONL line and checks the finding is
// created and enriched offline.
func TestImportNucleiPG(t *testing.T) {
	s := newIntelPGServer(t)
	line := `{"template-id":"CVE-2021-44228","info":{"name":"Log4Shell","severity":"critical","description":"JNDI lookup in Log4j","classification":{"cve-id":["CVE-2021-44228"],"cvss-score":10.0}},"matched-at":"https://example.test/"}`
	rec := httptest.NewRecorder()
	s.importNuclei(rec, intelRequest(t, "POST", "/api/intel/nuclei", map[string]any{
		"content": line,
		"enrich":  true,
	}))
	if rec.Code != 200 {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Imported int `json:"imported"`
		Findings []struct {
			FindingID int64   `json:"finding_id"`
			CVE       string  `json:"cve"`
			CVSS      float64 `json:"cvss_score"`
			State     string  `json:"state"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Imported != 1 || len(out.Findings) != 1 {
		t.Fatalf("imported = %d, findings = %+v", out.Imported, out.Findings)
	}
	got := out.Findings[0]
	if got.FindingID <= 0 || got.CVE != "CVE-2021-44228" || got.CVSS <= 0 {
		t.Fatalf("finding = %+v", got)
	}
}
