package intel

import (
	"context"
	"path/filepath"
	"testing"
)

func TestMemoryRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory", "engagement.sqlite")
	m, err := OpenMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := m.Put(ctx, MemoryEntry{Session: "eng-1", Kind: MemSubdomain, Key: "api.shop.test", Value: "10.0.0.5"}); err != nil {
		t.Fatal(err)
	}
	// Same key, new value: an update, not a duplicate.
	if err := m.Put(ctx, MemoryEntry{Session: "eng-1", Kind: MemSubdomain, Key: "api.shop.test", Value: "10.0.0.6"}); err != nil {
		t.Fatal(err)
	}
	e, ok, err := m.Get(ctx, "eng-1", MemSubdomain, "api.shop.test")
	if err != nil || !ok || e.Value != "10.0.0.6" {
		t.Fatalf("Get = %+v, %v, %v", e, ok, err)
	}
	if _, ok, _ := m.Get(ctx, "eng-2", MemSubdomain, "api.shop.test"); ok {
		t.Error("memory leaked across sessions")
	}
	list, err := m.List(ctx, "eng-1", MemSubdomain)
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen: memory survives the run.
	m2, err := OpenMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if _, ok, _ := m2.Get(ctx, "eng-1", MemSubdomain, "api.shop.test"); !ok {
		t.Error("memory did not survive reopening the database")
	}
	sessions, err := m2.Sessions(ctx)
	if err != nil || len(sessions) != 1 || sessions[0] != "eng-1" {
		t.Errorf("Sessions = %v, %v", sessions, err)
	}
}

func TestMemoryConfirmedVulnAndAttempts(t *testing.T) {
	m, err := OpenMemory("")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx := context.Background()
	if m.KnownConfirmed(ctx, "eng", "shop.test", "CVE-2021-44228") {
		t.Fatal("reported a vuln before it was recorded")
	}
	if err := m.RecordConfirmedVuln(ctx, "eng", "SHOP.test", "cve-2021-44228", "confirmed by template"); err != nil {
		t.Fatal(err)
	}
	if !m.KnownConfirmed(ctx, "eng", "shop.test", "CVE-2021-44228") {
		t.Error("host+CVE pair not remembered (should be case-insensitive)")
	}
	if err := m.RecordAttempt(ctx, "eng", "shop.test", "SQLi", "blocked by WAF"); err != nil {
		t.Fatal(err)
	}
	if !m.AttemptTried(ctx, "eng", "shop.test", "sqli") {
		t.Error("attempt not remembered")
	}
	if m.AttemptTried(ctx, "eng", "other.test", "sqli") {
		t.Error("attempt leaked to another host")
	}
}

func TestMemoryRequiresKeys(t *testing.T) {
	m, err := OpenMemory("")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx := context.Background()
	if err := m.Put(ctx, MemoryEntry{Kind: MemPort, Key: "x"}); err == nil {
		t.Error("expected an error without a session")
	}
	if err := m.RecordConfirmedVuln(ctx, "eng", "", "CVE-1", ""); err == nil {
		t.Error("expected an error without a host")
	}
}
