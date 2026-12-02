package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// SARIF 2.1.0 export. Findings map to one run's results; the rule id is derived
// from the finding type plus its check name, and CWE/CVE ids are carried in the
// rule metadata as tags.

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      *sarifText     `json:"fullDescription,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID        string             `json:"ruleId"`
	RuleIndex     int                `json:"ruleIndex"`
	Level         string             `json:"level"`
	Message       sarifText          `json:"message"`
	Locations     []sarifLocation    `json:"locations,omitempty"`
	BaselineState string             `json:"baselineState,omitempty"`
	Suppressions  []sarifSuppression `json:"suppressions,omitempty"`
	Properties    map[string]any     `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

var sarifURLRe = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)]+`)

// SARIF renders findings as a SARIF 2.1.0 log. enrichment supplies CWE/CVE tags
// when present; a nil map still produces a valid log.
func SARIF(fs []*db.DBFinding, enrichment map[int64]db.FindingEnrichment) ([]byte, error) {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)
	rules := map[string]sarifRule{}
	var ruleOrder []string
	var results []sarifResult
	for _, f := range items {
		id := sarifRuleID(f)
		if _, ok := rules[id]; !ok {
			r := sarifRule{
				ID:               id,
				Name:             findingTitle(f),
				ShortDescription: sarifText{Text: findingTitle(f)},
				DefaultConfiguration: sarifConfig{
					Level: sarifLevel(f.Severity),
				},
			}
			if s := strings.TrimSpace(f.Summary); s != "" {
				r.FullDescription = &sarifText{Text: s}
			}
			props := map[string]any{}
			var tags []string
			if f.VulnClass != "" {
				props["vulnClass"] = f.VulnClass
				tags = append(tags, f.VulnClass)
			}
			if e, ok := enrichment[f.ID]; ok {
				if e.CWE != "" {
					tags = append(tags, "CWE-"+strings.TrimPrefix(e.CWE, "CWE-"))
				}
				if e.CVEID != "" {
					tags = append(tags, e.CVEID)
				}
				if e.CVSSScore > 0 {
					props["security-severity"] = fmt.Sprintf("%.1f", e.CVSSScore)
				}
			}
			if len(tags) > 0 {
				props["tags"] = tags
			}
			if len(props) > 0 {
				r.Properties = props
			}
			rules[id] = r
			ruleOrder = append(ruleOrder, id)
		}
		res := sarifResult{
			RuleID:        id,
			Level:         sarifLevel(f.Severity),
			Message:       sarifText{Text: sarifMessage(f)},
			BaselineState: "new",
		}
		if u := firstURL(f); u != "" {
			res.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: u},
					Region:           &sarifRegion{StartLine: 1},
				},
			}}
		}
		results = append(results, res)
	}
	index := map[string]int{}
	var ruleList []sarifRule
	for i, id := range ruleOrder {
		index[id] = i
		ruleList = append(ruleList, rules[id])
	}
	for i := range results {
		results[i].RuleIndex = index[results[i].RuleID]
	}
	log := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "ARTEX",
				Version:        "1.0",
				InformationURI: "https://github.com/Autumn-27/artex",
				Rules:          ruleList,
			}},
			Results: results,
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}

func sarifRuleID(f *db.DBFinding) string {
	class := sanitizeRulePart(f.VulnClass)
	if class == "" {
		class = "finding"
	}
	check := sanitizeRulePart(f.Name)
	if check == "" {
		check = sanitizeRulePart(f.VulnClass)
	}
	if check == "" {
		check = "unspecified"
	}
	return class + "/" + check
}

func sanitizeRulePart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_' || r == '/':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func sarifMessage(f *db.DBFinding) string {
	if s := strings.TrimSpace(f.Summary); s != "" {
		return s
	}
	return findingTitle(f)
}

func firstURL(f *db.DBFinding) string {
	for _, field := range []string{f.Evidence, f.Summary, f.Name} {
		if m := sarifURLRe.FindString(field); m != "" {
			return strings.TrimRight(m, ".,;:!?)")
		}
	}
	return ""
}

// ValidateSARIF checks the structural invariants of a SARIF 2.1.0 log before it
// is written: version, at least one run, and rule/result references.
func ValidateSARIF(data []byte) error {
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		return fmt.Errorf("sarif: invalid JSON: %w", err)
	}
	if log.Version != "2.1.0" {
		return fmt.Errorf("sarif: version = %q, want 2.1.0", log.Version)
	}
	if len(log.Runs) == 0 {
		return fmt.Errorf("sarif: no runs")
	}
	for ri, run := range log.Runs {
		if run.Tool.Driver.Name == "" {
			return fmt.Errorf("sarif: run %d has no tool driver name", ri)
		}
		ids := map[string]bool{}
		for _, r := range run.Tool.Driver.Rules {
			if r.ID == "" {
				return fmt.Errorf("sarif: run %d has a rule without id", ri)
			}
			ids[r.ID] = true
		}
		for i, res := range run.Results {
			if res.RuleID == "" {
				return fmt.Errorf("sarif: run %d result %d has no ruleId", ri, i)
			}
			if !ids[res.RuleID] {
				return fmt.Errorf("sarif: run %d result %d references unknown rule %q", ri, i, res.RuleID)
			}
			if res.Message.Text == "" {
				return fmt.Errorf("sarif: run %d result %d has no message", ri, i)
			}
			switch res.Level {
			case "error", "warning", "note", "none", "":
			default:
				return fmt.Errorf("sarif: run %d result %d has invalid level %q", ri, i, res.Level)
			}
		}
	}
	return nil
}
