package intel

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestPoCMapperLocalAndExploitDB(t *testing.T) {
	dir := t.TempDir()
	index := filepath.Join(dir, "index.json")
	if err := os.WriteFile(index, []byte(`{"CVE-2024-1234":[{"source":"local","url":"https://example.test/poc","title":"Local PoC"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cache, err := OpenCache("")
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	m := NewPoCMapper(cache)
	m.Offline = true
	m.LocalIndexPath = index
	refs := m.Lookup(context.Background(), "cve-2024-1234")
	if len(refs) != 2 {
		t.Fatalf("got %d refs, want 2: %+v", len(refs), refs)
	}
	var sawLocal, sawExploit bool
	for _, r := range refs {
		switch r.Source {
		case "local":
			sawLocal = true
		case "exploitdb":
			sawExploit = true
		}
	}
	if !sawLocal || !sawExploit {
		t.Fatalf("missing reference sources: %+v", refs)
	}
	// Second lookup is served from the cache.
	again := m.Lookup(context.Background(), "CVE-2024-1234")
	if len(again) != len(refs) {
		t.Fatalf("cached lookup returned %d refs, want %d", len(again), len(refs))
	}
}

func TestPoCMapperRejectsInvalidCVE(t *testing.T) {
	m := NewPoCMapper(nil)
	if refs := m.Lookup(context.Background(), "not-a-cve"); refs != nil {
		t.Fatalf("expected nil for invalid CVE, got %+v", refs)
	}
}
