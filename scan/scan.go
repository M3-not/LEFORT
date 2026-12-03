// Package scan defines the finding shape shared by LEFORT's active scanners
// (the native Nuclei runner and the dependency-free YAML template engine).
// Both emit scan.Finding so downstream deduplication, evidence binding and
// reporting see one uniform record regardless of which engine produced it.
package scan

import (
	"fmt"
	"strings"

	"github.com/M3-not/lefort/db"
	"github.com/M3-not/lefort/intel"
)

// Finding is one match produced by an active scanner. It is a plain data
// record: the scanner packages fill it in, and the host converts it into the
// existing finding pipeline.
type Finding struct {
	Source      string            `json:"source"` // "nuclei" or "yamltpl"
	TemplateID  string            `json:"template_id"`
	Name        string            `json:"name"`
	Severity    string            `json:"severity"` // critical | high | medium | low
	Description string            `json:"description,omitempty"`
	CVE         string            `json:"cve,omitempty"`
	CWE         string            `json:"cwe,omitempty"`
	CVSSScore   float64           `json:"cvss_score,omitempty"`
	CVSSVector  string            `json:"cvss_vector,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	MatchedAt   string            `json:"matched_at"`
	Host        string            `json:"host,omitempty"`
	IP          string            `json:"ip,omitempty"`
	MatcherName string            `json:"matcher_name,omitempty"`
	Extracted   []string          `json:"extracted,omitempty"`
	Request     string            `json:"request,omitempty"`
	Response    string            `json:"response,omitempty"`
	Timestamp   string            `json:"timestamp,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// FromNuclei converts a parsed Nuclei hit into the shared finding shape.
func FromNuclei(f intel.NucleiFinding) Finding {
	return Finding{
		Source:      "nuclei",
		TemplateID:  f.TemplateID,
		Name:        f.Name,
		Severity:    intel.LEFORTSeverity(f.Severity),
		Description: f.Description,
		CVE:         strings.ToUpper(strings.TrimSpace(f.CVE)),
		CWE:         f.CWE,
		CVSSScore:   f.CVSSScore,
		CVSSVector:  f.CVSSVector,
		Tags:        f.Tags,
		MatchedAt:   f.MatchedAt,
		Host:        f.Host,
		IP:          f.IP,
		MatcherName: f.MatcherName,
		Extracted:   f.Extracted,
		Request:     f.Request,
		Response:    f.Response,
		Timestamp:   f.Timestamp,
	}
}

// LEFORTSeverity maps the finding's severity onto LEFORT's four-level scale.
// Unknown values degrade to "low" so a hit is still recorded.
func (f Finding) LEFORTSeverity() string {
	switch strings.ToLower(strings.TrimSpace(f.Severity)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	}
	if f.CVSSScore > 0 {
		return intel.SeverityLabel(f.CVSSScore)
	}
	return "low"
}

// VulnClass derives an LEFORT vulnerability class from the template tags and id.
func (f Finding) VulnClass() string {
	for _, want := range []struct {
		class string
		tags  []string
	}{
		{"sql_injection", []string{"sqli", "sql-injection"}},
		{"xss", []string{"xss"}},
		{"ssrf", []string{"ssrf"}},
		{"path_traversal", []string{"lfi", "path-traversal"}},
		{"rce", []string{"rce"}},
		{"default_credentials", []string{"default-login", "default-logins"}},
		{"misconfiguration", []string{"misconfig", "misconfiguration"}},
		{"information_disclosure", []string{"exposure", "exposed-panel"}},
		{"cors", []string{"cors"}},
		{"subdomain_takeover", []string{"takeover"}},
		{"vulnerable_component", []string{"cve"}},
	} {
		for _, tag := range f.Tags {
			for _, t := range want.tags {
				if strings.EqualFold(tag, t) {
					return want.class
				}
			}
		}
	}
	if f.CVE != "" {
		return "vulnerable_component"
	}
	id := strings.TrimSpace(f.TemplateID)
	if id == "" {
		id = strings.TrimSpace(f.Name)
	}
	if id == "" {
		return "scanner_finding"
	}
	return "scanner_" + sanitizeToken(id)
}

func sanitizeToken(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

// Evidence renders the matched request/response as the finding's evidence,
// truncated so one hit cannot dominate the findings table.
func (f Finding) Evidence() string {
	var b strings.Builder
	fmt.Fprintf(&b, "source: %s\ntemplate: %s\nmatched-at: %s\n", f.Source, f.TemplateID, f.MatchedAt)
	if f.MatcherName != "" {
		fmt.Fprintf(&b, "matcher: %s\n", f.MatcherName)
	}
	if f.CVE != "" {
		fmt.Fprintf(&b, "cve: %s\n", f.CVE)
	}
	if len(f.Extracted) > 0 {
		fmt.Fprintf(&b, "extracted: %s\n", strings.Join(f.Extracted, ", "))
	}
	if f.Request != "" {
		b.WriteString("\n--- request ---\n")
		b.WriteString(truncate(f.Request, 4<<10))
	}
	if f.Response != "" {
		b.WriteString("\n--- response ---\n")
		b.WriteString(truncate(f.Response, 8<<10))
	}
	return b.String()
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n[truncated]"
}

// RecordInput converts the finding into the existing finding pipeline's input.
// assetIDs may be nil; the host resolves the assets it already knows about.
func (f Finding) RecordInput(taskID, explorationID, intentID int64, assetIDs []int64, worker string) db.RecordFindingInput {
	name := strings.TrimSpace(f.Name)
	if name == "" {
		name = f.TemplateID
	}
	return db.RecordFindingInput{
		TaskID:        taskID,
		ExplorationID: explorationID,
		IntentID:      intentID,
		VulnClass:     f.VulnClass(),
		Name:          name,
		Severity:      f.LEFORTSeverity(),
		Summary:       strings.TrimSpace(f.Description),
		Evidence:      f.Evidence(),
		Worker:        worker,
		AssetIDs:      assetIDs,
	}
}
