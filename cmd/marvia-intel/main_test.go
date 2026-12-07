package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/M3-not/marvia/intel"
)

func TestRunUsageAndHelp(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 {
		t.Fatalf("no args: got exit %d, want 2", code)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"--help"}, &out, &errb); code != 0 {
		t.Fatalf("--help: got exit %d, want 0", code)
	}
	if !strings.Contains(out.String(), "AUTHORIZED TESTING ONLY") {
		t.Fatalf("help output missing authorization banner:\n%s", out.String())
	}
}

func TestRunUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"bogus"}, &out, &errb); code != 2 {
		t.Fatalf("unknown command: got exit %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "unknown command") {
		t.Fatalf("expected unknown-command message, got:\n%s", errb.String())
	}
}

func TestRunEnrichOfflineHeuristic(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "nvd.sqlite")
	var out, errb bytes.Buffer
	code := run([]string{
		"enrich", "--offline", "--cache", cache,
		"--class", "rce", "--title", "Remote code execution in login",
	}, &out, &errb)
	if code != 0 {
		t.Fatalf("enrich exit %d, stderr=%s", code, errb.String())
	}
	got := out.String()
	for _, want := range []string{"state", "heuristic", "cvss", "attack"} {
		if !strings.Contains(got, want) {
			t.Fatalf("enrich output missing %q:\n%s", want, got)
		}
	}
}

func TestRunEnrichJSON(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "nvd.sqlite")
	var out, errb bytes.Buffer
	code := run([]string{
		"enrich", "--json", "--offline", "--cache", cache,
		"--class", "sqli", "--title", "SQL injection",
	}, &out, &errb)
	if code != 0 {
		t.Fatalf("enrich --json exit %d, stderr=%s", code, errb.String())
	}
	var enr intel.Enrichment
	if err := json.Unmarshal(out.Bytes(), &enr); err != nil {
		t.Fatalf("decode enrichment: %v\n%s", err, out.String())
	}
	if enr.State != "heuristic" {
		t.Fatalf("state = %q, want heuristic", enr.State)
	}
	if enr.CVSSScore <= 0 {
		t.Fatalf("expected a positive heuristic score, got %v", enr.CVSSScore)
	}
}

func TestRunOpenAPI(t *testing.T) {
	spec := `openapi: 3.0.0
info:
  title: Demo API
  version: 1.0.0
paths:
  /users/{id}:
    get:
      operationId: getUser
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: integer
`
	path := filepath.Join(t.TempDir(), "openapi.yaml")
	if err := os.WriteFile(path, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"openapi", "--spec", path}, &out, &errb); code != 0 {
		t.Fatalf("openapi exit %d, stderr=%s", code, errb.String())
	}
	got := out.String()
	for _, want := range []string{"Demo API", "endpoints: 1", "GET", "/users/{id}", "getUser"} {
		if !strings.Contains(got, want) {
			t.Fatalf("openapi output missing %q:\n%s", want, got)
		}
	}
}

func TestRunOpenAPIRequiresSpec(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"openapi"}, &out, &errb); code != 2 {
		t.Fatalf("missing --spec: got exit %d, want 2", code)
	}
}

func TestRunNuclei(t *testing.T) {
	line := `{"template-id":"CVE-2021-44228","info":{"name":"Log4Shell","severity":"critical","classification":{"cve-id":["CVE-2021-44228"],"cvss-score":10.0}},"matched-at":"https://example.test/"}`
	path := filepath.Join(t.TempDir(), "nuclei.jsonl")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"nuclei", "--input", path}, &out, &errb); code != 0 {
		t.Fatalf("nuclei exit %d, stderr=%s", code, errb.String())
	}
	got := out.String()
	for _, want := range []string{"CVE-2021-44228", "critical", "1 finding(s)"} {
		if !strings.Contains(got, want) {
			t.Fatalf("nuclei output missing %q:\n%s", want, got)
		}
	}
}

func TestRunMemory(t *testing.T) {
	db := filepath.Join(t.TempDir(), "mem.sqlite")
	mem, err := intel.OpenMemory(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := mem.Put(ctx, intel.MemoryEntry{
		Session: "eng-1", Kind: "subdomain", Key: "api.example.test", Value: "live",
	}); err != nil {
		t.Fatal(err)
	}
	mem.Close()

	var out, errb bytes.Buffer
	if code := run([]string{"memory", "--db", db, "--session", "eng-1"}, &out, &errb); code != 0 {
		t.Fatalf("memory exit %d, stderr=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "api.example.test") {
		t.Fatalf("memory output missing stored entry:\n%s", out.String())
	}
}

func TestRunNucleiSARIF(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "nuclei.jsonl")
	line := `{"template-id":"exposed-panel","info":{"name":"Exposed panel","severity":"medium","tags":["exposure"]},"matched-at":"https://example.test/admin"}`
	if err := os.WriteFile(in, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "out.sarif")
	var out, errb bytes.Buffer
	if code := run([]string{"nuclei", "--input", in, "--sarif", outPath}, &out, &errb); code != 0 {
		t.Fatalf("nuclei --sarif exit %d, stderr=%s", code, errb.String())
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"version": "2.1.0"`) || !strings.Contains(string(data), `"runs"`) {
		t.Fatalf("unexpected SARIF output:\n%s", data)
	}
}

func TestRunDiff(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.json")
	cur := filepath.Join(dir, "cur.json")
	// Finding field names are exported without JSON tags, so the export uses them.
	baseJSON := `[{"ID":1,"Scheme":"https","Host":"app.example.test","Port":443,"Path":"/a","VulnClass":"xss","Name":"Reflected XSS","Severity":"high"}]`
	curJSON := `[{"ID":2,"Scheme":"https","Host":"app.example.test","Port":443,"Path":"/a","VulnClass":"xss","Name":"Reflected XSS","Severity":"high"},` +
		`{"ID":3,"Scheme":"https","Host":"app.example.test","Port":443,"Path":"/b","VulnClass":"sqli","Name":"SQL injection","Severity":"critical"}]`
	if err := os.WriteFile(base, []byte(baseJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cur, []byte(curJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"diff", "--baseline", base, "--current", cur}, &out, &errb); code != 0 {
		t.Fatalf("diff exit %d, stderr=%s", code, errb.String())
	}
	got := out.String()
	for _, want := range []string{"Differential Report", "New", "Unchanged", "SQL injection"} {
		if !strings.Contains(got, want) {
			t.Fatalf("diff output missing %q:\n%s", want, got)
		}
	}
}
