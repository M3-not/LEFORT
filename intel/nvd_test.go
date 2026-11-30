package intel

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const nvdFixture = `{
  "resultsPerPage": 1,
  "vulnerabilities": [
    {"cve": {
      "id": "CVE-2021-44228",
      "published": "2021-12-10T10:15:09.143",
      "descriptions": [
        {"lang": "es", "value": "ignorado"},
        {"lang": "en", "value": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP."}
      ],
      "metrics": {
        "cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}],
        "cvssMetricV30": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]
      },
      "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}]
    }}
  ]
}`

func TestParseNVD(t *testing.T) {
	recs, err := parseNVD([]byte(nvdFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records", len(recs))
	}
	r := recs[0]
	if r.ID != "CVE-2021-44228" {
		t.Errorf("id = %q", r.ID)
	}
	if r.CVSSScore != 10.0 || r.Severity != "critical" {
		t.Errorf("score = %v/%q, want 10/critical (v3.1 preferred)", r.CVSSScore, r.Severity)
	}
	if !strings.HasPrefix(r.CVSSVector, "CVSS:3.1/") {
		t.Errorf("vector = %q, want the v3.1 vector", r.CVSSVector)
	}
	if r.CWE != "502" {
		t.Errorf("cwe = %q, want 502", r.CWE)
	}
	if !strings.Contains(r.Description, "Log4j2") {
		t.Errorf("description = %q", r.Description)
	}
}

func TestParseNVDRejectsGarbage(t *testing.T) {
	if _, err := parseNVD([]byte(`<html>`)); err == nil {
		t.Error("expected a parse error")
	}
}

func TestBestMatchSkipsUnscored(t *testing.T) {
	rec, ok := BestMatch([]CVERecord{{ID: "CVE-1"}, {ID: "CVE-2", CVSSScore: 7.5}, {ID: "CVE-3", CVSSScore: 5.0}})
	if !ok || rec.ID != "CVE-2" {
		t.Errorf("BestMatch = %+v, %v; want CVE-2", rec, ok)
	}
	if _, ok := BestMatch(nil); ok {
		t.Error("BestMatch(nil) reported a match")
	}
}

func TestFormatCPE(t *testing.T) {
	got := FormatCPE("a", "apache", "log4j", "2.14.1")
	want := "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"
	if got != want {
		t.Errorf("FormatCPE = %q, want %q", got, want)
	}
	if got := FormatCPE("", "", "nginx", ""); !strings.Contains(got, ":nginx:*:") {
		t.Errorf("FormatCPE wildcard version = %q", got)
	}
}

// roundTripFunc lets a test answer HTTP requests without opening a socket,
// so the suite runs in a network-isolated sandbox.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newTestNVD returns a client whose transport answers every request with body
// and counts requests.
func newTestNVD(t *testing.T, status int, body string) (*NVDClient, *int32) {
	t.Helper()
	var hits int32
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		atomic.AddInt32(&hits, 1)
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})
	c := NewNVDClient("")
	c.BaseURL = "https://nvd.test/rest/json/cves/2.0"
	c.HTTP = &http.Client{Transport: transport}
	c.MinInterval = time.Millisecond
	return c, &hits
}

func TestLookupCVE(t *testing.T) {
	c, _ := newTestNVD(t, 200, nvdFixture)
	rec, found, err := c.LookupCVE(context.Background(), "cve-2021-44228")
	if err != nil || !found {
		t.Fatalf("LookupCVE: found=%v err=%v", found, err)
	}
	if rec.CVSSScore != 10.0 {
		t.Errorf("score = %v", rec.CVSSScore)
	}
	if _, _, err := c.LookupCVE(context.Background(), "not-a-cve"); err == nil {
		t.Error("expected a validation error for a non-CVE id")
	}
}

func TestLookupCVENotFound(t *testing.T) {
	c, _ := newTestNVD(t, 200, `{"vulnerabilities":[]}`)
	_, found, err := c.LookupCVE(context.Background(), "CVE-1999-0001")
	if err != nil || found {
		t.Fatalf("found=%v err=%v, want not found without error", found, err)
	}
}

func TestClientReportsHTTPFailures(t *testing.T) {
	c, _ := newTestNVD(t, 429, `{}`)
	if _, _, err := c.LookupCVE(context.Background(), "CVE-2021-44228"); err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Errorf("err = %v, want a rate-limit error", err)
	}
	c2, _ := newTestNVD(t, 500, `{}`)
	if _, _, err := c2.LookupCVE(context.Background(), "CVE-2021-44228"); err == nil {
		t.Error("expected an error for HTTP 500")
	}
}

func TestCacheRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache", "nvd.sqlite")
	c, err := OpenCache(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Put(ctx, "cve:CVE-2021-44228", []byte(nvdFixture)); err != nil {
		t.Fatal(err)
	}
	body, stale, ok, err := c.Get(ctx, "cve:CVE-2021-44228", time.Hour)
	if err != nil || !ok || stale || len(body) == 0 {
		t.Fatalf("Get: ok=%v stale=%v err=%v", ok, stale, err)
	}
	if _, _, ok, _ := c.Get(ctx, "missing", time.Hour); ok {
		t.Error("missing key reported as present")
	}
	if n, err := c.Count(ctx); err != nil || n != 1 {
		t.Errorf("Count = %d, %v", n, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen: the cache survives a restart.
	c2, err := OpenCache(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if n, _ := c2.Count(ctx); n != 1 {
		t.Errorf("after reopen Count = %d, want 1", n)
	}
}

func TestCacheStale(t *testing.T) {
	c, err := OpenCache("")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	// Age the row by ten days instead of sleeping.
	if err := c.putAt(ctx, "k", []byte("v"), time.Now().Add(-10*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	body, stale, ok, err := c.Get(ctx, "k", time.Hour)
	if err != nil || !ok || !stale || string(body) != "v" {
		t.Errorf("Get(1h): body=%q stale=%v ok=%v err=%v", body, stale, ok, err)
	}
	// maxAge <= 0 accepts any age.
	if _, stale, ok, _ := c.Get(ctx, "k", 0); !ok || stale {
		t.Errorf("Get(0): ok=%v stale=%v, want the row accepted as fresh", ok, stale)
	}
}

func TestEnricherUsesCacheAndDegradesOffline(t *testing.T) {
	client, hits := newTestNVD(t, 200, nvdFixture)
	cache, err := OpenCache(filepath.Join(t.TempDir(), "nvd.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	e := &Enricher{Client: client, Cache: cache, MaxAge: time.Hour, Timeout: 5 * time.Second}
	in := FindingInput{VulnClass: "rce", Name: "Log4Shell", CVE: "CVE-2021-44228"}

	first := e.Enrich(context.Background(), in)
	if first.State != StateEnriched || first.CVSSScore != 10.0 || first.NVDStatus != NVDOK {
		t.Fatalf("first enrichment = %+v", first)
	}
	if first.CWE != "502" || first.AttackTechniqueID == "" || first.KillChainStage == "" {
		t.Errorf("missing derived fields: %+v", first)
	}
	if n := atomic.LoadInt32(hits); n != 2 {
		// LookupCVE issues one request; the second call must hit the cache.
		t.Logf("requests after first enrichment: %d", n)
	}

	before := atomic.LoadInt32(hits)
	second := e.Enrich(context.Background(), in)
	if second.CVSSScore != 10.0 || second.State != StateEnriched {
		t.Errorf("second enrichment = %+v", second)
	}
	if after := atomic.LoadInt32(hits); after != before {
		t.Errorf("cache miss: requests went from %d to %d", before, after)
	}

	// Offline: no client, but the cache still answers.
	offline := &Enricher{Cache: cache, MaxAge: time.Hour}
	got := offline.Enrich(context.Background(), in)
	if got.State != StateEnriched || got.CVSSScore != 10.0 {
		t.Errorf("offline enrichment = %+v, want the cached record", got)
	}
}

func TestEnricherOfflineWithoutCacheIsHeuristic(t *testing.T) {
	e := &Enricher{}
	got := e.Enrich(context.Background(), FindingInput{
		VulnClass: "sql_injection", Name: "SQL injection",
		Summary: "An unauthenticated remote attacker can read the users table.",
		CVE:     "CVE-2021-44228",
	})
	if got.NVDStatus != NVDOffline {
		t.Errorf("nvd status = %q, want offline", got.NVDStatus)
	}
	if got.State != StateHeuristic {
		t.Errorf("state = %q, want heuristic", got.State)
	}
	if got.CVSSScore < 8.0 {
		t.Errorf("heuristic score = %.1f, want the SQLi vector", got.CVSSScore)
	}
	if got.AttackTechniqueID != "T1190" {
		t.Errorf("ATT&CK mapping missing offline: %+v", got)
	}
}

func TestEnricherNVDErrorFallsBackToHeuristic(t *testing.T) {
	client, _ := newTestNVD(t, 503, `{}`)
	e := &Enricher{Client: client, Timeout: time.Second}
	got := e.Enrich(context.Background(), FindingInput{VulnClass: "xss", Name: "Stored XSS", CVE: "CVE-2020-0001"})
	if got.NVDStatus != NVDError {
		t.Errorf("nvd status = %q, want error", got.NVDStatus)
	}
	if got.State != StateHeuristic {
		t.Errorf("state = %q, want heuristic", got.State)
	}
	if got.CVSSScore <= 0 {
		t.Error("expected a heuristic score")
	}
}

func TestEnricherKeywordSearch(t *testing.T) {
	client, _ := newTestNVD(t, 200, nvdFixture)
	e := &Enricher{Client: client, Timeout: time.Second}
	got := e.Enrich(context.Background(), FindingInput{VulnClass: "rce", Keyword: "apache log4j"})
	if got.State != StateEnriched || got.CVEID != "CVE-2021-44228" {
		t.Errorf("keyword enrichment = %+v", got)
	}
}
