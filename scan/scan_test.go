package scan

import (
	"strings"
	"testing"

	"github.com/M3-not/lefort/intel"
)

func TestFromNucleiPreservesMetadata(t *testing.T) {
	f := FromNuclei(intel.NucleiFinding{
		TemplateID: "CVE-2021-44228",
		Name:       "Log4Shell",
		Severity:   "critical",
		CVE:        "cve-2021-44228",
		CWE:        "CWE-502",
		Tags:       []string{"cve", "rce"},
		MatchedAt:  "https://app.example.com/",
	})
	if f.Source != "nuclei" {
		t.Fatalf("source = %q", f.Source)
	}
	if f.CVE != "CVE-2021-44228" {
		t.Fatalf("cve not normalised: %q", f.CVE)
	}
	if f.LEFORTSeverity() != "critical" {
		t.Fatalf("severity = %q", f.LEFORTSeverity())
	}
	if f.VulnClass() != "rce" {
		t.Fatalf("vuln class = %q", f.VulnClass())
	}
}

func TestLEFORTSeverityFallsBackToCVSS(t *testing.T) {
	f := Finding{Severity: "info", CVSSScore: 7.5}
	if got := f.LEFORTSeverity(); got != "high" {
		t.Fatalf("severity = %q, want high", got)
	}
	if got := (Finding{Severity: "unknown"}).LEFORTSeverity(); got != "low" {
		t.Fatalf("unknown severity = %q, want low", got)
	}
}

func TestVulnClassFromTagsAndID(t *testing.T) {
	cases := []struct {
		f    Finding
		want string
	}{
		{Finding{Tags: []string{"xss"}}, "xss"},
		{Finding{Tags: []string{"sqli"}}, "sql_injection"},
		{Finding{Tags: []string{"takeover"}}, "subdomain_takeover"},
		{Finding{CVE: "CVE-2020-0001"}, "vulnerable_component"},
		{Finding{TemplateID: "exposed-panel"}, "scanner_exposed_panel"},
		{Finding{}, "scanner_finding"},
	}
	for _, c := range cases {
		if got := c.f.VulnClass(); got != c.want {
			t.Errorf("VulnClass(%+v) = %q, want %q", c.f, got, c.want)
		}
	}
}

func TestEvidenceAndRecordInput(t *testing.T) {
	f := Finding{
		Source:     "yamltpl",
		TemplateID: "missing-headers",
		Name:       "Missing security headers",
		Severity:   "medium",
		MatchedAt:  "https://app.example.com/",
		Request:    "GET / HTTP/1.1",
		Response:   "HTTP/1.1 200 OK",
	}
	ev := f.Evidence()
	if !strings.Contains(ev, "missing-headers") || !strings.Contains(ev, "--- request ---") {
		t.Fatalf("evidence missing pieces: %q", ev)
	}
	in := f.RecordInput(7, 11, 13, []int64{1, 2}, "worker-1")
	if in.TaskID != 7 || in.Severity != "medium" || in.Name != "Missing security headers" {
		t.Fatalf("record input = %+v", in)
	}
	if in.VulnClass == "" {
		t.Fatal("empty vuln class")
	}
}
