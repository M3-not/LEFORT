// Package diff compares two completed runs at finding level. Findings are
// deduplicated before diffing so a renamed parameter or a rehosted asset does
// not create noise, then classified as new, fixed, regressed or unchanged.
package diff

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/dedup"
	"github.com/Autumn-27/artex/report"
)

// Class is one diff classification.
type Class string

const (
	New       Class = "new"
	Fixed     Class = "fixed"
	Regressed Class = "regressed"
	Unchanged Class = "unchanged"
)

// Result is one classified finding.
type Result struct {
	Class       Class         `json:"class"`
	Fingerprint string        `json:"fingerprint"`
	Finding     dedup.Finding `json:"finding"`
}

// Summary holds the counts per class and severity.
type Summary struct {
	New        int                      `json:"new"`
	Fixed      int                      `json:"fixed"`
	Regressed  int                      `json:"regressed"`
	Unchanged  int                      `json:"unchanged"`
	BySeverity map[string]map[Class]int `json:"by_severity"`
}

// Report is the full diff.
type Report struct {
	Baseline string   `json:"baseline"`
	Current  string   `json:"current"`
	Results  []Result `json:"results"`
	Summary  Summary  `json:"summary"`
}

// Compare classifies current against baseline. everFixed holds fingerprints that
// were fixed in an earlier run; a current finding whose fingerprint is in that
// set is a regression rather than a new finding.
func Compare(baseline, current []dedup.Finding, opts dedup.Options, everFixed map[string]bool) Report {
	base := representative(baseline, opts)
	cur := representative(current, opts)
	rep := Report{Results: []Result{}, Summary: Summary{BySeverity: map[string]map[Class]int{}}}

	add := func(class Class, fp string, f dedup.Finding) {
		rep.Results = append(rep.Results, Result{Class: class, Fingerprint: fp, Finding: f})
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "unknown"
		}
		if rep.Summary.BySeverity[sev] == nil {
			rep.Summary.BySeverity[sev] = map[Class]int{}
		}
		rep.Summary.BySeverity[sev][class]++
		switch class {
		case New:
			rep.Summary.New++
		case Fixed:
			rep.Summary.Fixed++
		case Regressed:
			rep.Summary.Regressed++
		case Unchanged:
			rep.Summary.Unchanged++
		}
	}

	for fp, f := range cur {
		if _, ok := base[fp]; ok {
			add(Unchanged, fp, f)
		} else if everFixed[fp] {
			add(Regressed, fp, f)
		} else {
			add(New, fp, f)
		}
	}
	for fp, f := range base {
		if _, ok := cur[fp]; !ok {
			add(Fixed, fp, f)
		}
	}
	sort.SliceStable(rep.Results, func(i, j int) bool {
		if rep.Results[i].Class != rep.Results[j].Class {
			return classOrder(rep.Results[i].Class) < classOrder(rep.Results[j].Class)
		}
		return rep.Results[i].Fingerprint < rep.Results[j].Fingerprint
	})
	return rep
}

func representative(fs []dedup.Finding, opts dedup.Options) map[string]dedup.Finding {
	out := map[string]dedup.Finding{}
	for _, g := range dedup.Cluster(fs, opts) {
		out[g.Fingerprint] = g.Keep
	}
	return out
}

func classOrder(c Class) int {
	switch c {
	case Regressed:
		return 0
	case New:
		return 1
	case Fixed:
		return 2
	default:
		return 3
	}
}

// Markdown renders the standalone diff report.
func Markdown(rep Report) string {
	var b strings.Builder
	b.WriteString("# Differential Report\n\n")
	if rep.Baseline != "" || rep.Current != "" {
		fmt.Fprintf(&b, "- **Baseline**: %s\n- **Current**: %s\n", nz(rep.Baseline, "(unknown)"), nz(rep.Current, "(unknown)"))
	}
	fmt.Fprintf(&b, "- **New**: %d\n- **Fixed**: %d\n- **Regressed**: %d\n- **Unchanged**: %d\n\n",
		rep.Summary.New, rep.Summary.Fixed, rep.Summary.Regressed, rep.Summary.Unchanged)
	for _, class := range []Class{Regressed, New, Fixed, Unchanged} {
		var items []Result
		for _, r := range rep.Results {
			if r.Class == class {
				items = append(items, r)
			}
		}
		if len(items) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n", title(string(class)), len(items))
		for _, r := range items {
			fmt.Fprintf(&b, "- [%s] %s — %s\n", strings.ToUpper(nz(r.Finding.Severity, "info")), nz(r.Finding.Name, nz(r.Finding.VulnClass, "finding")), r.Fingerprint)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func title(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// SARIF renders the diff as SARIF 2.1.0. New and regressed findings are
// baselineState "new"; unchanged findings are suppressed as external; fixed
// findings are baselineState "absent" and suppressed.
func SARIF(rep Report) ([]byte, error) {
	rules := map[string]map[string]any{}
	var ruleOrder []string
	var results []map[string]any
	for _, r := range rep.Results {
		id := ruleID(r.Finding)
		if _, ok := rules[id]; !ok {
			rules[id] = map[string]any{
				"id":                   id,
				"name":                 nz(r.Finding.Name, nz(r.Finding.VulnClass, "finding")),
				"shortDescription":     map[string]any{"text": nz(r.Finding.Name, nz(r.Finding.VulnClass, "finding"))},
				"defaultConfiguration": map[string]any{"level": level(r.Finding.Severity)},
			}
			ruleOrder = append(ruleOrder, id)
		}
		res := map[string]any{
			"ruleId":  id,
			"level":   level(r.Finding.Severity),
			"message": map[string]any{"text": nz(r.Finding.Summary, nz(r.Finding.Name, "finding"))},
			"properties": map[string]any{
				"diffClass":   string(r.Class),
				"fingerprint": r.Fingerprint,
			},
		}
		switch r.Class {
		case Unchanged:
			res["baselineState"] = "unchanged"
			res["suppressions"] = []map[string]any{{"kind": "external", "justification": "unchanged from baseline"}}
		case Fixed:
			res["baselineState"] = "absent"
			res["suppressions"] = []map[string]any{{"kind": "external", "justification": "fixed since baseline"}}
		default:
			res["baselineState"] = "new"
		}
		results = append(results, res)
	}
	index := map[string]int{}
	var ruleList []map[string]any
	for i, id := range ruleOrder {
		index[id] = i
		ruleList = append(ruleList, rules[id])
	}
	for _, res := range results {
		if i, ok := index[res["ruleId"].(string)]; ok {
			res["ruleIndex"] = i
		}
	}
	log := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name": "ARTEX-diff", "version": "1.0",
				"informationUri": "https://github.com/Autumn-27/artex",
				"rules":          ruleList,
			}},
			"results": results,
		}},
	}
	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := report.ValidateSARIF(data); err != nil {
		return nil, err
	}
	return data, nil
}

func ruleID(f dedup.Finding) string {
	class := sanitize(f.VulnClass)
	if class == "" {
		class = "finding"
	}
	name := sanitize(f.Name)
	if name == "" {
		name = "unspecified"
	}
	return class + "/" + name
}

func sanitize(s string) string {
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

func level(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}
