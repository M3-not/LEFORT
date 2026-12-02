package diff

import (
	"testing"

	"github.com/Autumn-27/artex/dedup"
)

func f(id int64, path, class, name, sev string) dedup.Finding {
	return dedup.Finding{ID: id, Scheme: "https", Host: "example.test", Path: path, VulnClass: class, Name: name, Severity: sev}
}

func TestCompareClassification(t *testing.T) {
	opts := dedup.DefaultOptions()
	baseline := []dedup.Finding{f(1, "/a", "xss", "A", "high"), f(2, "/b", "sqli", "B", "critical")}
	current := []dedup.Finding{f(2, "/b", "sqli", "B", "critical"), f(3, "/c", "ssrf", "C", "high"), f(4, "/d", "rce", "D", "medium")}
	fpC := dedup.Fingerprint(current[1], opts)
	everFixed := map[string]bool{fpC: true}
	rep := Compare(baseline, current, opts, everFixed)
	if rep.Summary.Unchanged != 1 || rep.Summary.Fixed != 1 || rep.Summary.Regressed != 1 || rep.Summary.New != 1 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	classes := map[string]Class{}
	for _, r := range rep.Results {
		classes[r.Finding.Name] = r.Class
	}
	if classes["B"] != Unchanged || classes["A"] != Fixed || classes["C"] != Regressed || classes["D"] != New {
		t.Fatalf("unexpected classes: %+v", classes)
	}
}

func TestDiffSARIFValid(t *testing.T) {
	opts := dedup.DefaultOptions()
	baseline := []dedup.Finding{f(1, "/a", "xss", "A", "high")}
	current := []dedup.Finding{f(1, "/a", "xss", "A", "high"), f(2, "/b", "sqli", "B", "critical")}
	rep := Compare(baseline, current, opts, nil)
	data, err := SARIF(rep)
	if err != nil {
		t.Fatalf("SARIF() error = %v", err)
	}
	if len(data) == 0 {
		t.Fatal("empty SARIF")
	}
}
