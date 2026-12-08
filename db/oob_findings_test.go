package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestOOBFindingIdempotentAndConfirmable covers the OOB auto-candidate loop:
// the first hit creates a pending candidate, a repeated hit for the same token
// appends evidence instead of duplicating, and confirm/dismiss transitions
// persist. It needs PostgreSQL and skips when none is reachable.
func TestOOBFindingIdempotentAndConfirmable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	task, err := d.CreateTask("[test] oob candidate", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	token := fmt.Sprintf("oob-test-%d", time.Now().UnixNano())
	defer d.Exec(`DELETE FROM findings WHERE oob_token=$1`, token)
	defer d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)

	id1, created1, err := d.AddOrAppendOOBFinding(task.ID, token, "oob-callback", "OOB callback: test", "medium", "first hit", "evidence one", "oob", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !created1 {
		t.Fatal("first hit did not create a finding")
	}
	id2, created2, err := d.AddOrAppendOOBFinding(task.ID, token, "oob-callback", "OOB callback: test", "medium", "second hit", "evidence two", "oob", nil)
	if err != nil {
		t.Fatal(err)
	}
	if created2 {
		t.Fatal("repeated hit created a duplicate finding")
	}
	if id2 != id1 {
		t.Fatalf("repeated hit id = %d, want %d", id2, id1)
	}

	f, err := d.GetFinding(id1)
	if err != nil {
		t.Fatal(err)
	}
	if f == nil {
		t.Fatal("finding not found")
	}
	if f.Source != "oob" || f.OOBToken != token {
		t.Fatalf("source/token = %q/%q", f.Source, f.OOBToken)
	}
	if f.Status != FindingPending {
		t.Fatalf("status = %q, want pending candidate", f.Status)
	}
	if !strings.Contains(f.Evidence, "evidence one") || !strings.Contains(f.Evidence, "evidence two") {
		t.Fatalf("evidence did not accumulate: %q", f.Evidence)
	}

	if _, err := d.SetFindingStatus(id1, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if f, _ = d.GetFinding(id1); f.Status != FindingConfirmed {
		t.Fatalf("confirm did not persist: %q", f.Status)
	}
	if _, err := d.SetFindingStatus(id1, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if f, _ = d.GetFinding(id1); f.Status != FindingFalsePositive {
		t.Fatalf("dismiss did not persist: %q", f.Status)
	}
}
