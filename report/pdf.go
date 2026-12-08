package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/M3-not/marvia/db"
	"github.com/M3-not/marvia/intel"
)

// PDFOptions is the context a PDF report needs beyond the findings themselves.
type PDFOptions struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	// Scope lists the in-scope hosts/URLs, when the caller knows them.
	Scope []string
	// Coverage is optional; when present its gaps are summarized.
	Coverage *db.CoverageLedger
	// Enrichment is keyed by finding id. A missing entry is not an error: the
	// report scores the finding with the heuristic scorer and says so.
	Enrichment map[int64]db.FindingEnrichment
	// Preset selects the report depth: "" / "technical" renders the full report;
	// "executive" renders a summary-only report (cover, executive summary, top
	// findings and remediation roadmap).
	Preset string
}

// pdfFinding is the normalized shape every report section renders.
type pdfFinding struct {
	ID               int64
	Title            string
	Class            string
	Severity         string
	Summary          string
	Evidence         string
	Verification     string
	VerificationNote string
	PoE              int
	TrafficCount     int
	CreatedAt        time.Time

	CVSS       float64
	Vector     string
	CVE        string
	CWE        string
	Tactic     string
	Technique  string
	TechID     string
	Stage      string
	IntelState string
	IntelNote  string
	Confidence string
}

// PDF renders the task report (exploration findings) as a PDF.
func PDF(in Input) ([]byte, error) {
	opts := PDFOptions{
		Title: in.Title, Goal: in.Goal, GeneratedAt: in.GeneratedAt,
		AssetCounts: in.AssetCounts, Coverage: in.Coverage, Enrichment: in.Enrichment,
		Preset: in.Preset,
	}
	fs := make([]*db.DBFinding, 0, len(in.Findings))
	for _, n := range in.Findings {
		v := parseFinding(n)
		q := qualityFromRows(n.ID, in.Quality)
		fs = append(fs, &db.DBFinding{
			ID: n.ID, NodeID: &n.ID, VulnClass: v.VulnClass, Name: v.Name,
			Severity: v.Severity, Summary: v.Summary, Evidence: v.PoC,
			VerificationStatus: q.Verification, VerificationNote: q.VerificationNote,
			PoELevel: q.PoE, TrafficCount: q.TrafficCount, CreatedAt: n.CreatedAt,
			Report: q.Report,
		})
	}
	return PDFFindings(fs, opts)
}

// PDFFindings renders a batch of standalone findings as a PDF report.
func PDFFindings(fs []*db.DBFinding, opts PDFOptions) ([]byte, error) {
	if opts.GeneratedAt.IsZero() {
		opts.GeneratedAt = time.Now()
	}
	items := make([]pdfFinding, 0, len(fs))
	for _, f := range fs {
		items = append(items, newPDFFinding(f, opts.Enrichment[f.ID]))
	}
	sortPDFFindings(items)

	doc := newPDFDoc(nz(opts.Title, "Penetration Test Report"), "MARVIA — Penetration Test Report")
	renderCover(doc, opts)
	if strings.EqualFold(strings.TrimSpace(opts.Preset), "executive") {
		renderExecutiveSummary(doc, items, opts)
		top := items
		if len(top) > 10 {
			top = top[:10]
		}
		renderFindingsTable(doc, top)
		renderRemediationRoadmap(doc, items)
		return doc.bytes(), nil
	}
	renderExecutiveSummary(doc, items, opts)
	renderScope(doc, opts)
	renderMethodology(doc)
	renderFindingsTable(doc, items)
	renderFindingDetails(doc, items)
	renderAttackPath(doc, items)
	renderRemediationRoadmap(doc, items)
	renderCompliance(doc, items)
	renderAppendix(doc, items, opts)
	return doc.bytes(), nil
}

// newPDFFinding normalizes a findings row plus its enrichment.
func newPDFFinding(f *db.DBFinding, e db.FindingEnrichment) pdfFinding {
	out := pdfFinding{
		ID:               f.ID,
		Title:            findingTitle(f),
		Class:            f.VulnClass,
		Severity:         strings.ToLower(nz(f.Severity, "info")),
		Summary:          strings.TrimSpace(f.Summary),
		Evidence:         strings.TrimSpace(f.Evidence),
		Verification:     f.VerificationStatus,
		VerificationNote: f.VerificationNote,
		PoE:              f.PoELevel,
		TrafficCount:     f.TrafficCount,
		CreatedAt:        f.CreatedAt,
		CVE:              e.CVEID,
		CWE:              e.CWE,
		Tactic:           e.AttackTactic,
		Technique:        e.AttackTechnique,
		TechID:           e.AttackTechniqueID,
		Stage:            e.KillChainStage,
		Confidence:       e.Confidence,
		IntelState:       e.State,
		IntelNote:        e.Note,
		CVSS:             e.CVSSScore,
		Vector:           e.CVSSVector,
	}
	if out.Severity == "" || out.Severity == "info" {
		if e.Severity != "" {
			out.Severity = e.Severity
		}
	}
	if out.CVSS <= 0 {
		// No stored enrichment: score now so the table can still be ordered by
		// CVSS. The state says the number is a local estimate.
		score := intel.ScoreFinding(f.VulnClass, f.Name, f.Summary, f.Evidence)
		out.CVSS, out.Vector = score.BaseScore, score.VectorStr
		out.Confidence = score.Confidence
		if out.IntelState == "" {
			out.IntelState = intel.StateHeuristic
			out.IntelNote = "scored at report time by the local heuristic (no stored enrichment)"
		}
	}
	if out.Tactic == "" {
		m := intel.MapAttack(f.VulnClass, f.Name, f.Summary, f.Evidence)
		out.Tactic, out.Technique, out.TechID, out.Stage = m.Tactic, m.Technique, m.TechniqueID, m.Stage
	}
	if out.CWE == "" {
		out.CWE = intel.InferCWE(f.VulnClass, f.Name, f.Summary)
	}
	if out.Severity == "" && out.CVSS > 0 {
		out.Severity = intel.SeverityLabel(out.CVSS)
	}
	return out
}

// sortPDFFindings orders findings by CVSS descending, then severity, then
// recency, so the report's table and detail sections agree.
func sortPDFFindings(items []pdfFinding) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].CVSS != items[j].CVSS {
			return items[i].CVSS > items[j].CVSS
		}
		ri, rj := intel.SeverityRank(items[i].Severity), intel.SeverityRank(items[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})
}

// riskLevel is the highest severity present, or "none" for an empty report.
func riskLevel(items []pdfFinding) string {
	best := ""
	bestRank := 99
	for _, f := range items {
		if r := intel.SeverityRank(f.Severity); r < bestRank {
			best, bestRank = f.Severity, r
		}
	}
	if best == "" {
		return "none"
	}
	return best
}

func severityCounts(items []pdfFinding) map[string]int {
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	return counts
}

func renderCover(doc *pdfDoc, opts PDFOptions) {
	doc.y = 150
	doc.textAt(pdfMargin, doc.y, 10, false, "F1", 0.45, "MARVIA — AUTHORIZED SECURITY ASSESSMENT")
	doc.y += 26
	doc.textAt(pdfMargin, doc.y, 26, true, "F2", 0.05, "Penetration Test Report")
	doc.y += 34
	doc.rule(pdfMargin, doc.y, pdfPageWidth-2*pdfMargin, 1.2, 0.3)
	doc.y += 20
	doc.textAt(pdfMargin, doc.y, 15, true, "F2", 0.1, nz(opts.Title, "Unnamed task"))
	doc.y += 26
	doc.keyValue("Engagement goal", nz(opts.Goal, "(unspecified)"))
	doc.keyValue("Generated", opts.GeneratedAt.Format("2006-01-02 15:04:05 MST"))
	doc.keyValue("Classification", "Confidential. Prepared for authorized testing only; findings describe systems the engagement was permitted to assess.")
	doc.y += 40
	doc.paragraph("This document is generated from findings MARVIA recorded during the engagement. Every finding lists the evidence that supports it and the confidence in that evidence; an unverified finding is labelled as such rather than presented as confirmed.")
	doc.addPage()
}

func renderExecutiveSummary(doc *pdfDoc, items []pdfFinding, opts PDFOptions) {
	doc.heading("1. Executive Summary", 1)
	counts := severityCounts(items)
	risk := riskLevel(items)
	doc.keyValue("Overall risk", strings.ToUpper(risk))
	doc.paragraph(fmt.Sprintf(
		"The engagement recorded %d finding(s). %d are critical and %d are high severity; these should be remediated before the affected systems handle production or sensitive data. The table below orders every finding by CVSS v3.1 base score so the most severe issues are read first.",
		len(items), counts[intel.SeverityCritical], counts[intel.SeverityHigh]))
	doc.table(
		[]string{"Severity", "Count", "Meaning"},
		[]float64{100, 60, 343},
		[][]string{
			{"Critical", itoa(counts[intel.SeverityCritical]), "Exploitation is likely to lead to full compromise; fix immediately."},
			{"High", itoa(counts[intel.SeverityHigh]), "Serious impact or a reliable path to it; fix in the current cycle."},
			{"Medium", itoa(counts[intel.SeverityMedium]), "Requires specific conditions; schedule a fix."},
			{"Low", itoa(counts[intel.SeverityLow]), "Limited impact; address with routine maintenance."},
			{"Unrated", itoa(counts[""] + counts["info"]), "No severity recorded; review manually."},
		})
	if len(items) > 0 {
		doc.paragraph("The highest-scoring finding is: " + items[0].Title + " (" + intel.FormatScore(items[0].CVSS, items[0].Severity) + ").")
	}
	if opts.Coverage != nil {
		doc.keyValue("Coverage ledger", fmt.Sprintf("%d entries, %d open gaps", len(opts.Coverage.Entries), len(opts.Coverage.Gaps)))
		if opts.Coverage.Completeness != nil {
			doc.keyValue("Completeness", opts.Coverage.Completeness.State+" — "+opts.Coverage.Completeness.Caveat)
		}
	}
}

func renderScope(doc *pdfDoc, opts PDFOptions) {
	doc.heading("2. Scope", 1)
	if len(opts.Scope) > 0 {
		for _, s := range opts.Scope {
			doc.bullet(s)
		}
	}
	types := make([]string, 0, len(opts.AssetCounts))
	for t := range opts.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	if len(types) > 0 {
		rows := make([][]string, 0, len(types))
		total := 0
		for _, t := range types {
			rows = append(rows, []string{t, itoa(opts.AssetCounts[t])})
			total += opts.AssetCounts[t]
		}
		rows = append(rows, []string{"total", itoa(total)})
		doc.table([]string{"Asset type", "Count"}, []float64{300, 80}, rows)
	}
	if len(opts.Scope) == 0 && len(types) == 0 {
		doc.paragraph("No scope inventory was attached to this export. Confirm the authorized target list before acting on any finding.")
	}
}

func renderMethodology(doc *pdfDoc) {
	doc.heading("3. Methodology", 1)
	doc.paragraph("MARVIA runs a dual-graph exploration: a task graph records what is being tested and why, and a coverage graph records which assets and surfaces have been examined. Findings are recorded only when an agent can attach evidence, and each finding carries a proof-of-exploitation level and a verification state.")
	for _, b := range []string{
		"Reconnaissance and asset discovery record hosts, ports and web surfaces into the asset graph.",
		"Each hypothesis becomes a task; results and dead ends are kept so the same check is not repeated blindly.",
		"Findings are enriched with CVE/CVSS/CWE data from NVD where available, and scored locally where it is not.",
		"Traffic captured through the recording proxy is bound to a finding as its evidence.",
	} {
		doc.bullet(b)
	}
}

func renderFindingsTable(doc *pdfDoc, items []pdfFinding) {
	doc.heading("4. Findings Overview", 1)
	if len(items) == 0 {
		doc.paragraph("No vulnerabilities were confirmed in this engagement.")
		return
	}
	rows := make([][]string, 0, len(items))
	for i, f := range items {
		rows = append(rows, []string{
			itoa(i + 1),
			strings.ToUpper(f.Severity),
			intel.FormatScore(f.CVSS, ""),
			f.Title,
			nz(f.CVE, "—"),
			attackCell(f),
		})
	}
	doc.table(
		[]string{"#", "Severity", "CVSS", "Finding", "CVE", "ATT&CK"},
		[]float64{22, 62, 52, 200, 78, 89},
		rows)
	doc.paragraph("CVSS values come from NVD when the finding maps to a CVE, and from MARVIA's local heuristic scorer otherwise. The per-finding detail below states which source was used.")
}

// attackCell renders "T1190 Initial Access" compactly for the table.
func attackCell(f pdfFinding) string {
	if f.TechID == "" {
		return "—"
	}
	return f.TechID + " " + f.Tactic
}

func renderFindingDetails(doc *pdfDoc, items []pdfFinding) {
	doc.heading("5. Finding Details", 1)
	if len(items) == 0 {
		doc.paragraph("Nothing to detail.")
		return
	}
	for i, f := range items {
		doc.need(120)
		doc.heading(fmt.Sprintf("%d. [%s] %s", i+1, strings.ToUpper(nz(f.Severity, "info")), f.Title), 2)
		doc.keyValue("Vulnerability class", nz(f.Class, "uncategorized"))
		doc.keyValue("CVSS v3.1", intel.FormatScore(f.CVSS, f.Severity))
		doc.keyValue("CVSS vector", nz(f.Vector, "—"))
		doc.keyValue("CVE", nz(f.CVE, "none recorded"))
		doc.keyValue("CWE", cweCell(f.CWE))
		doc.keyValue("ATT&CK", techniqueCell(f))
		doc.keyValue("Intelligence source", intelSourceCell(f))
		doc.keyValue("Verification", nz(verificationLabel(f.Verification), "Unverified"))
		if f.VerificationNote != "" {
			doc.keyValue("Verification note", oneLine(f.VerificationNote))
		}
		doc.keyValue("Proof of exploitation", fmt.Sprintf("level %d; %d bound traffic exchange(s)", f.PoE, f.TrafficCount))
		if f.Summary != "" {
			doc.keyValue("Description", f.Summary)
		}
		if f.Evidence != "" {
			doc.need(40)
			doc.textAt(pdfMargin, doc.y, 9.5, true, "F2", 0.15, "Evidence")
			doc.y += 14
			doc.mono(truncateBytes(f.Evidence, 6<<10))
		}
		doc.need(40)
		doc.textAt(pdfMargin, doc.y, 9.5, true, "F2", 0.15, "Remediation")
		doc.y += 14
		for _, step := range Remediation(f.Class, f.Title) {
			doc.bullet(step)
		}
		doc.y += 6
	}
}

func cweCell(cwe string) string {
	if cwe == "" {
		return "unmapped"
	}
	if rank := intel.CWEInTop25(cwe); rank > 0 {
		return fmt.Sprintf("CWE-%s (CWE Top 25 #%d)", cwe, rank)
	}
	return "CWE-" + cwe
}

func techniqueCell(f pdfFinding) string {
	if f.TechID == "" {
		return "unmapped"
	}
	return fmt.Sprintf("%s — %s (%s, %s)", f.TechID, f.Technique, f.Tactic, intel.StageLabel(f.Stage))
}

func intelSourceCell(f pdfFinding) string {
	switch f.IntelState {
	case intel.StateEnriched:
		return "NVD" + confidenceSuffix(f.Confidence)
	case intel.StateHeuristic:
		s := "local heuristic (CVE/CWE not confirmed by NVD)" + confidenceSuffix(f.Confidence)
		if f.IntelNote != "" {
			s += "; " + oneLine(f.IntelNote)
		}
		return s
	case intel.StateUnenriched:
		return "unenriched — no CVSS signal in the finding text"
	}
	return "not enriched"
}

func confidenceSuffix(c string) string {
	if c == "" {
		return ""
	}
	return " (confidence: " + c + ")"
}

func renderAttackPath(doc *pdfDoc, items []pdfFinding) {
	doc.heading("6. Attack Path", 1)
	byStage := map[string][]pdfFinding{}
	for _, f := range items {
		stage := f.Stage
		if stage == "" {
			stage = intel.StageInitialAccess
		}
		byStage[stage] = append(byStage[stage], f)
	}
	doc.paragraph("Confirmed findings are placed on the ATT&CK kill-chain stage they evidence. A stage with no finding is not a statement that the stage is impossible, only that this engagement did not confirm a step there.")
	for _, stage := range intel.KillChainStages {
		fs := byStage[stage]
		doc.need(40)
		doc.textAt(pdfMargin, doc.y, 10.5, true, "F2", 0.1, intel.StageLabel(stage))
		doc.y += 15
		if len(fs) == 0 {
			doc.textAt(pdfMargin+12, doc.y, 9, false, "F1", 0.45, "No confirmed finding at this stage.")
			doc.y += 16
			continue
		}
		for _, f := range fs {
			doc.bullet(fmt.Sprintf("%s — %s", f.Title, intel.FormatScore(f.CVSS, f.Severity)))
		}
		doc.y += 4
	}
}

func renderRemediationRoadmap(doc *pdfDoc, items []pdfFinding) {
	doc.heading("7. Remediation Roadmap", 1)
	if len(items) == 0 {
		doc.paragraph("No remediation is required from this engagement.")
		return
	}
	counts := severityCounts(items)
	windows := map[string]string{
		intel.SeverityCritical: "within 7 days",
		intel.SeverityHigh:     "within 30 days",
		intel.SeverityMedium:   "within 90 days",
		intel.SeverityLow:      "next maintenance cycle",
	}
	var rows [][]string
	for _, sev := range []string{intel.SeverityCritical, intel.SeverityHigh, intel.SeverityMedium, intel.SeverityLow} {
		if counts[sev] == 0 {
			continue
		}
		first := ""
		for _, f := range items {
			if f.Severity == sev {
				first = f.Title
				break
			}
		}
		rows = append(rows, []string{strings.ToUpper(sev), itoa(counts[sev]), windows[sev], first})
	}
	doc.table([]string{"Severity", "Findings", "Target", "First item"}, []float64{70, 55, 110, 268}, rows)
	doc.paragraph("Start with the highest CVSS items in each band. Fixing a shared root cause (a missing authorization check, an unparameterized query builder) usually closes several findings at once; the per-finding remediation steps above name the shared component where it is known.")
}

func renderCompliance(doc *pdfDoc, items []pdfFinding) {
	doc.heading("8. Compliance Checklist", 1)
	doc.paragraph("Each control is marked fail when at least one finding maps to it. A control with no finding is marked not-tested: a penetration test cannot certify the absence of a weakness it did not look for.")
	inputs := make([]intel.ComplianceInput, 0, len(items))
	for _, f := range items {
		inputs = append(inputs, intel.ComplianceInput{
			Title: f.Title, VulnClass: f.Class, Summary: f.Summary, Evidence: f.Evidence, CWE: f.CWE,
		})
	}
	rows := intel.ComplianceChecklist(inputs)
	var owasp, cwe [][]string
	for _, r := range rows {
		cell := []string{r.ID, r.Name, strings.ToUpper(r.Status), truncateBytes(r.Evidence, 120)}
		if r.Framework == "OWASP Top 10 2021" {
			owasp = append(owasp, cell)
		} else {
			cwe = append(cwe, cell)
		}
	}
	doc.textAt(pdfMargin, doc.y, 10.5, true, "F2", 0.1, "OWASP Top 10 (2021)")
	doc.y += 16
	doc.table([]string{"ID", "Category", "Status", "Evidence"}, []float64{62, 175, 62, 204}, owasp)
	doc.textAt(pdfMargin, doc.y, 10.5, true, "F2", 0.1, "CWE Top 25 (2024)")
	doc.y += 16
	doc.table([]string{"CWE", "Weakness", "Status", "Evidence"}, []float64{52, 185, 62, 204}, cwe)
}

func renderAppendix(doc *pdfDoc, items []pdfFinding, opts PDFOptions) {
	doc.heading("9. Appendix", 1)
	doc.paragraph("Evidence index. Full request and response bodies remain in the traffic store attached to each finding; this appendix lists what was bound.")
	var rows [][]string
	for _, f := range items {
		rows = append(rows, []string{
			itoa(int(f.ID)), f.Title, nz(f.Verification, "unverified"),
			itoa(f.TrafficCount), f.CreatedAt.Format("2006-01-02 15:04"),
		})
	}
	if len(rows) > 0 {
		doc.table([]string{"Finding", "Title", "Verification", "Bindings", "Recorded"}, []float64{52, 245, 80, 55, 71}, rows)
	}
	enriched, heuristic, unenriched := 0, 0, 0
	for _, f := range items {
		switch f.IntelState {
		case intel.StateEnriched:
			enriched++
		case intel.StateHeuristic:
			heuristic++
		default:
			unenriched++
		}
	}
	doc.keyValue("Intelligence coverage", fmt.Sprintf("%d from NVD, %d scored heuristically, %d unenriched", enriched, heuristic, unenriched))
	if opts.Coverage != nil && len(opts.Coverage.Gaps) > 0 {
		doc.textAt(pdfMargin, doc.y, 10.5, true, "F2", 0.1, "Coverage gaps")
		doc.y += 16
		for i, g := range opts.Coverage.Gaps {
			if i == reportMaxGaps {
				doc.bullet(fmt.Sprintf("and %d more (see the coverage API)", len(opts.Coverage.Gaps)-reportMaxGaps))
				break
			}
			doc.bullet(g.String())
		}
	}
}

// truncateBytes cuts s to max bytes on a rune boundary and marks the cut.
func truncateBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := s[:max]
	for len(cut) > 0 && !utf8Valid(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "\n[truncated]"
}
