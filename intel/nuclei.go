package intel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// NucleiFinding is one hit from a Nuclei JSONL export. It is a plain data
// record: this package reads Nuclei output, it does not run Nuclei. An
// operator runs the scanner under their own authorization and imports the
// result here.
type NucleiFinding struct {
	TemplateID  string   `json:"template_id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"` // critical | high | medium | low | info | unknown
	Description string   `json:"description"`
	CVE         string   `json:"cve,omitempty"`
	CWE         string   `json:"cwe,omitempty"`
	CVSSScore   float64  `json:"cvss_score,omitempty"`
	CVSSVector  string   `json:"cvss_vector,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	MatchedAt   string   `json:"matched_at"`
	Host        string   `json:"host,omitempty"`
	IP          string   `json:"ip,omitempty"`
	MatcherName string   `json:"matcher_name,omitempty"`
	Extracted   []string `json:"extracted,omitempty"`
	Request     string   `json:"request,omitempty"`
	Response    string   `json:"response,omitempty"`
	Timestamp   string   `json:"timestamp,omitempty"`
}

// nucleiLine is the shape of one line of `nuclei -jsonl` output.
type nucleiLine struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string   `json:"name"`
		Severity       string   `json:"severity"`
		Description    string   `json:"description"`
		Tags           []string `json:"tags"`
		Classification struct {
			CVEID      []string `json:"cve-id"`
			CWEID      []string `json:"cwe-id"`
			CVSSScore  float64  `json:"cvss-score"`
			CVSSMetric string   `json:"cvss-metrics"`
		} `json:"classification"`
	} `json:"info"`
	MatchedAt       string   `json:"matched-at"`
	Host            string   `json:"host"`
	IP              string   `json:"ip"`
	MatcherName     string   `json:"matcher-name"`
	ExtractedResult []string `json:"extracted-results"`
	Request         string   `json:"request"`
	Response        string   `json:"response"`
	Timestamp       string   `json:"timestamp"`
	Type            string   `json:"type"`
}

// ParseNucleiJSON reads Nuclei JSONL output. Blank lines are skipped; a
// malformed line is reported with its line number instead of silently
// dropping a finding.
func ParseNucleiJSON(r io.Reader) ([]NucleiFinding, error) {
	sc := bufio.NewScanner(r)
	// Nuclei embeds full request/response bodies; the default 64 KiB line
	// limit is too small.
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	var out []NucleiFinding
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l nucleiLine
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			return out, fmt.Errorf("nuclei: line %d: %w", lineNo, err)
		}
		out = append(out, l.finding())
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("nuclei: read: %w", err)
	}
	return out, nil
}

// ParseNucleiLine parses one line of `nuclei -jsonl` output. A blank line
// returns ok=false. It is the streaming counterpart of ParseNucleiJSON, used by
// the native runner so findings are surfaced while the scanner is still running.
func ParseNucleiLine(line []byte) (NucleiFinding, bool, error) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return NucleiFinding{}, false, nil
	}
	var l nucleiLine
	if err := json.Unmarshal(line, &l); err != nil {
		return NucleiFinding{}, false, err
	}
	return l.finding(), true, nil
}

func (l nucleiLine) finding() NucleiFinding {
	f := NucleiFinding{
		TemplateID: l.TemplateID, Name: l.Info.Name,
		Severity: strings.ToLower(l.Info.Severity), Description: l.Info.Description,
		Tags: l.Info.Tags, MatchedAt: l.MatchedAt, Host: l.Host, IP: l.IP,
		MatcherName: l.MatcherName, Extracted: l.ExtractedResult,
		Request: l.Request, Response: l.Response, Timestamp: l.Timestamp,
	}
	if len(l.Info.Classification.CVEID) > 0 {
		f.CVE = strings.ToUpper(l.Info.Classification.CVEID[0])
	}
	if len(l.Info.Classification.CWEID) > 0 {
		f.CWE = CWEID(l.Info.Classification.CWEID[0])
	}
	f.CVSSScore = l.Info.Classification.CVSSScore
	f.CVSSVector = l.Info.Classification.CVSSMetric
	if f.Severity == "" || f.Severity == "unknown" {
		f.Severity = SeverityLabel(f.CVSSScore)
	}
	return f
}

// LEFORTSeverity maps a Nuclei severity onto LEFORT's four-level scale. Nuclei's
// "info" and "unknown" have no LEFORT equivalent; they become "low" so the
// finding is still recorded and visible.
func LEFORTSeverity(nucleiSeverity string) string {
	switch strings.ToLower(strings.TrimSpace(nucleiSeverity)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	}
	return SeverityLow
}

// VulnClassForNuclei derives an LEFORT vulnerability class from a Nuclei hit,
// preferring the template's tags and falling back to its id.
func VulnClassForNuclei(f NucleiFinding) string {
	// Specific classes first: a template tagged ["cve","rce"] is an RCE, and
	// the generic "cve" tag must not mask that.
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
	return "nuclei_" + strings.ReplaceAll(f.TemplateID, "-", "_")
}

// EvidenceForNuclei renders the matched request/response as the finding's
// evidence, truncated so one hit cannot dominate the findings table.
func EvidenceForNuclei(f NucleiFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "template: %s\nmatched-at: %s\n", f.TemplateID, f.MatchedAt)
	if f.MatcherName != "" {
		fmt.Fprintf(&b, "matcher: %s\n", f.MatcherName)
	}
	if len(f.Extracted) > 0 {
		fmt.Fprintf(&b, "extracted: %s\n", strings.Join(f.Extracted, ", "))
	}
	if f.Request != "" {
		b.WriteString("\n--- request ---\n")
		b.WriteString(truncateUTF8(f.Request, 4<<10))
	}
	if f.Response != "" {
		b.WriteString("\n--- response ---\n")
		b.WriteString(truncateUTF8(f.Response, 8<<10))
	}
	return b.String()
}

// truncateUTF8 cuts s to at most max bytes without splitting a rune.
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := s[:max]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "\n[truncated]"
}
