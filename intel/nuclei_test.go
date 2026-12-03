package intel

import (
	"strings"
	"testing"
)

const nucleiFixture = `{"template-id":"CVE-2021-44228","info":{"name":"Apache Log4j RCE","severity":"critical","description":"JNDI lookup","tags":["cve","rce","log4j"],"classification":{"cve-id":["cve-2021-44228"],"cwe-id":["cwe-502"],"cvss-score":10.0,"cvss-metrics":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}},"matched-at":"https://shop.test/api","host":"shop.test","ip":"10.0.0.5","matcher-name":"jndi","extracted-results":["${jndi:ldap://x}"],"request":"GET /api HTTP/1.1","response":"HTTP/1.1 200 OK","timestamp":"2026-01-01T00:00:00Z"}
{"template-id":"tech-detect","info":{"name":"Nginx","severity":"info","tags":["tech"]},"matched-at":"https://shop.test/","host":"shop.test"}

`

func TestParseNucleiJSON(t *testing.T) {
	got, err := ParseNucleiJSON(strings.NewReader(nucleiFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings", len(got))
	}
	f := got[0]
	if f.TemplateID != "CVE-2021-44228" || f.CVE != "CVE-2021-44228" || f.CWE != "502" {
		t.Errorf("finding = %+v", f)
	}
	if f.Severity != "critical" || f.CVSSScore != 10.0 || !strings.HasPrefix(f.CVSSVector, "CVSS:3.1/") {
		t.Errorf("severity/score = %+v", f)
	}
	if f.MatchedAt != "https://shop.test/api" || len(f.Extracted) != 1 {
		t.Errorf("finding = %+v", f)
	}
	if got[1].Severity != "info" {
		t.Errorf("info severity preserved as %q", got[1].Severity)
	}
}

func TestParseNucleiJSONReportsBadLine(t *testing.T) {
	_, err := ParseNucleiJSON(strings.NewReader("{\"ok\":true}\nnot json\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("err = %v, want a line-numbered parse error", err)
	}
}

func TestLEFORTSeverity(t *testing.T) {
	for in, want := range map[string]string{
		"critical": "critical", "HIGH": "high", "medium": "medium", "low": "low",
		"info": "low", "unknown": "low", "": "low",
	} {
		if got := LEFORTSeverity(in); got != want {
			t.Errorf("LEFORTSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVulnClassForNuclei(t *testing.T) {
	for _, tc := range []struct {
		f    NucleiFinding
		want string
	}{
		{NucleiFinding{Tags: []string{"cve", "rce"}}, "rce"},
		{NucleiFinding{Tags: []string{"cve"}, CVE: "CVE-2021-1"}, "vulnerable_component"},
		{NucleiFinding{TemplateID: "custom-check"}, "nuclei_custom_check"},
		{NucleiFinding{Tags: []string{"default-login"}}, "default_credentials"},
	} {
		if got := VulnClassForNuclei(tc.f); got != tc.want {
			t.Errorf("VulnClassForNuclei(%+v) = %q, want %q", tc.f, got, tc.want)
		}
	}
}

func TestEvidenceForNucleiTruncates(t *testing.T) {
	ev := EvidenceForNuclei(NucleiFinding{
		TemplateID: "t", MatchedAt: "https://x", Response: strings.Repeat("A", 20000),
	})
	if len(ev) > 12000 {
		t.Errorf("evidence is %d bytes, want it truncated", len(ev))
	}
	if !strings.Contains(ev, "[truncated]") {
		t.Error("truncated evidence is not marked")
	}
}
