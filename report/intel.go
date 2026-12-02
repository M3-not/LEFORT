package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intel"
)

// enrichmentBullets renders the intelligence layer's fields for one finding.
// It returns "" when the finding has no enrichment row, so a Markdown export
// produced before enrichment looks exactly as it did.
func enrichmentBullets(e db.FindingEnrichment) string {
	if e.FindingID == 0 && e.State == "" {
		return ""
	}
	var b strings.Builder
	if e.CVSSScore > 0 {
		fmt.Fprintf(&b, "- **CVSS v3.1**: %s", intel.FormatScore(e.CVSSScore, e.Severity))
		if e.CVSSVector != "" {
			fmt.Fprintf(&b, " — `%s`", e.CVSSVector)
		}
		b.WriteString("\n")
	}
	if e.CVEID != "" {
		fmt.Fprintf(&b, "- **CVE**: %s\n", e.CVEID)
	}
	if e.CWE != "" {
		if rank := intel.CWEInTop25(e.CWE); rank > 0 {
			fmt.Fprintf(&b, "- **CWE**: CWE-%s (CWE Top 25 #%d)\n", e.CWE, rank)
		} else {
			fmt.Fprintf(&b, "- **CWE**: CWE-%s\n", e.CWE)
		}
	}
	if e.AttackTechniqueID != "" {
		fmt.Fprintf(&b, "- **ATT&CK**: %s %s — %s (%s)\n",
			e.AttackTechniqueID, e.AttackTechnique, e.AttackTactic, intel.StageLabel(e.KillChainStage))
	}
	for _, r := range e.PoCReferences {
		if strings.TrimSpace(r.URL) == "" {
			continue
		}
		title := strings.TrimSpace(r.Title)
		if title == "" {
			title = r.Source
		}
		fmt.Fprintf(&b, "- **Public PoC**: [%s](%s) — %s\n", title, r.URL, r.Source)
	}
	if src := intelSourceLine(e); src != "" {
		fmt.Fprintf(&b, "- **Intelligence source**: %s\n", src)
	}
	return b.String()
}

// intelSourceLine states where the CVSS/CWE data came from, and says so when a
// lookup failed rather than letting a heuristic score pass as NVD data.
func intelSourceLine(e db.FindingEnrichment) string {
	switch e.State {
	case intel.StateEnriched:
		return "NVD" + confidenceSuffix(e.Confidence)
	case intel.StateHeuristic:
		s := "local heuristic" + confidenceSuffix(e.Confidence)
		if e.NVDStatus == intel.NVDOffline {
			s += " — NVD not reachable (offline)"
		} else if e.NVDStatus == intel.NVDError {
			s += " — NVD lookup failed"
		} else if e.NVDStatus == intel.NVDNotFound {
			s += " — no NVD record for the named CVE"
		}
		return s
	case intel.StateUnenriched:
		return "unenriched — no CVSS signal in the finding text"
	}
	return ""
}

// SingleFindingMarkdownWithIntel is SingleFindingMarkdown plus the
// intelligence block.
func SingleFindingMarkdownWithIntel(f *db.DBFinding, enrichment map[int64]db.FindingEnrichment, generatedAt time.Time) string {
	e, ok := enrichment[f.ID]
	if !ok {
		return SingleFindingMarkdown(f, generatedAt)
	}
	base := SingleFindingMarkdown(f, generatedAt)
	// Insert the intelligence block after the "Generated at" line, so the
	// card keeps its existing order and the new data sits with the metadata.
	marker := "\n"
	if idx := strings.Index(base, "- **Generated at**:"); idx >= 0 {
		if end := strings.Index(base[idx:], "\n"); end >= 0 {
			marker = base[idx+end:]
			head := base[:idx+end]
			return head + "\n" + enrichmentBullets(e) + marker
		}
	}
	return base + "\n" + enrichmentBullets(e)
}
