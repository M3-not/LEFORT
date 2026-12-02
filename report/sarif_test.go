package report

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSARIFOutputValid(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, VulnClass: "xss", Name: "Reflected XSS", Severity: "high", Summary: "q reflects HTML", Evidence: "GET https://example.test/search?q=1"},
		{ID: 2, VulnClass: "misconfiguration", Name: "Missing header", Severity: "low", Summary: "no CSP"},
	}
	enr := map[int64]db.FindingEnrichment{1: {FindingID: 1, CWE: "79", CVEID: "CVE-2024-1234", CVSSScore: 8.1}}
	data, err := SARIF(fs, enr)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSARIF(data); err != nil {
		t.Fatalf("invalid SARIF: %v\n%s", err, data)
	}
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 2 {
		t.Fatalf("unexpected run shape: %+v", log.Runs)
	}
	levels := map[string]string{}
	for _, r := range log.Runs[0].Results {
		levels[r.RuleID] = r.Level
	}
	if levels["xss/reflected-xss"] != "error" {
		t.Fatalf("high severity should map to error: %v", levels)
	}
	if levels["misconfiguration/missing-header"] != "note" {
		t.Fatalf("low severity should map to note: %v", levels)
	}
	var foundTag bool
	for _, r := range log.Runs[0].Tool.Driver.Rules {
		if r.ID != "xss/reflected-xss" {
			continue
		}
		tags, _ := r.Properties["tags"].([]any)
		for _, tag := range tags {
			if tag == "CWE-79" || tag == "CVE-2024-1234" {
				foundTag = true
			}
		}
	}
	if !foundTag {
		t.Fatalf("expected CWE/CVE tags in rule metadata: %+v", log.Runs[0].Tool.Driver.Rules)
	}
}

func TestValidateSARIFRejectsBadVersion(t *testing.T) {
	if err := ValidateSARIF([]byte(`{"version":"2.0.0","runs":[]}`)); err == nil {
		t.Fatal("expected version error")
	}
}
