package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intel"
)

func TestFindingsMarkdownUnchangedWithoutEnrichment(t *testing.T) {
	fs := sampleFindings()
	now := time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)
	plain := FindingsMarkdown(fs, now)
	withNil := FindingsMarkdownWithIntel(fs, nil, now)
	if plain != withNil {
		t.Error("FindingsMarkdownWithIntel with a nil map changed the document")
	}
	if strings.Contains(plain, "CVSS") || strings.Contains(plain, "ATT&CK") {
		t.Error("unenriched Markdown gained intelligence fields")
	}
}

func TestFindingsMarkdownRendersEnrichment(t *testing.T) {
	fs := sampleFindings()
	enrichment := map[int64]db.FindingEnrichment{
		2: {
			FindingID: 2, CVEID: "CVE-2021-44228", CVSSScore: 10.0,
			CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", Severity: "critical",
			CWE: "502", AttackTactic: "Initial Access", AttackTechnique: "Exploit Public-Facing Application",
			AttackTechniqueID: "T1190", KillChainStage: intel.StageInitialAccess,
			Confidence: intel.ConfidenceHigh, State: intel.StateEnriched, NVDStatus: intel.NVDOK,
		},
		1: {
			FindingID: 1, CVSSScore: 9.8, Severity: "critical", CWE: "89",
			AttackTechniqueID: "T1190", AttackTechnique: "Exploit Public-Facing Application",
			AttackTactic: "Initial Access", KillChainStage: intel.StageInitialAccess,
			Confidence: intel.ConfidenceMedium, State: intel.StateHeuristic, NVDStatus: intel.NVDOffline,
		},
	}
	md := FindingsMarkdownWithIntel(fs, enrichment, time.Now())
	for _, want := range []string{
		"- **Enriched from NVD**: 1 of 3",
		"- **CVE**: CVE-2021-44228",
		"- **CWE**: CWE-502",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
		"- **ATT&CK**: T1190",
		"Intelligence source**: NVD (confidence: high)",
		"Intelligence source**: local heuristic (confidence: medium) — NVD not reachable (offline)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown does not contain %q", want)
		}
	}
}

func TestSingleFindingMarkdownWithIntel(t *testing.T) {
	f := sampleFindings()[1]
	enrichment := map[int64]db.FindingEnrichment{
		f.ID: {FindingID: f.ID, CVEID: "CVE-2021-44228", CVSSScore: 10, Severity: "critical", State: intel.StateEnriched, NVDStatus: intel.NVDOK},
	}
	md := SingleFindingMarkdownWithIntel(f, enrichment, time.Now())
	if !strings.Contains(md, "- **CVE**: CVE-2021-44228") {
		t.Errorf("single-finding Markdown missing enrichment:\n%s", md)
	}
	// The intelligence block sits with the metadata, before the summary.
	if strings.Index(md, "- **CVE**") > strings.Index(md, "## Summary") {
		t.Error("intelligence block was appended after the summary instead of with the metadata")
	}
	if plain := SingleFindingMarkdownWithIntel(f, nil, time.Now()); plain != SingleFindingMarkdown(f, time.Now()) {
		t.Error("single-finding Markdown changed without enrichment")
	}
}
