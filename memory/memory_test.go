package memory

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateRecallAndPriorContext(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Update("Example.COM", FieldLastExploitMethod, "sqlmap"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordCredential("example.com", "admin:secret"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordVuln("example.com", "CVE-2021-44228"); err != nil {
		t.Fatal(err)
	}
	m, ok, err := s.Recall("example.com")
	if err != nil || !ok {
		t.Fatalf("Recall: ok=%v err=%v", ok, err)
	}
	if m.LastExploitMethod != "sqlmap" || len(m.SuccessfulCreds) != 1 || len(m.ConfirmedVulns) != 1 {
		t.Fatalf("unexpected memory: %+v", m)
	}
	pc := s.PriorContext("example.com")
	for _, want := range []string{"Previously on this target", "sqlmap", "admin:secret", "CVE-2021-44228"} {
		if !strings.Contains(pc, want) {
			t.Errorf("prior context missing %q: %s", want, pc)
		}
	}
}

func TestPrune(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.Update("old.example", FieldNotes, "stale")
	// Prune with a zero-day window removes everything older than now.
	n, err := s.Prune(1)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("fresh entry pruned: %d", n)
	}
}
