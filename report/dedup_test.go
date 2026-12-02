package report

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/dedup"
)

func TestDeduplicateFindingsKeepsHighestSeverity(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, VulnClass: "xss", Name: "Reflected XSS", Severity: "medium", Evidence: "GET https://example.test/search?q=1"},
		{ID: 2, VulnClass: "xss", Name: "Reflected XSS", Severity: "high", Evidence: "GET https://example.test/search?q=2"},
		{ID: 3, VulnClass: "sqli", Name: "SQL injection", Severity: "critical", Evidence: "GET https://example.test/item?id=1"},
	}
	out := DeduplicateFindings(fs, dedup.DefaultOptions())
	if len(out) != 2 {
		t.Fatalf("got %d findings, want 2", len(out))
	}
	ids := map[int64]bool{}
	for _, f := range out {
		ids[f.ID] = true
	}
	if !ids[2] || !ids[3] {
		t.Fatalf("expected findings 2 and 3, got %v", ids)
	}
}
