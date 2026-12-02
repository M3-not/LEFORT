package auth

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intel"
	"github.com/Autumn-27/artex/memory"
)

func TestCredentialStorePutListAndMemory(t *testing.T) {
	dir := t.TempDir()
	mem, err := memory.Open(filepath.Join(dir, "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	s, err := Open(filepath.Join(dir, "creds.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetMemory(mem)
	if err := s.Put(Credential{Target: "example.com", Username: "admin", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	list, err := s.List("example.com")
	if err != nil || len(list) != 1 || list[0].Username != "admin" {
		t.Fatalf("List: %+v err=%v", list, err)
	}
	if _, ok, _ := s.Get("example.com", "admin"); !ok {
		t.Fatal("Get did not find the credential")
	}
	if pc := mem.PriorContext("example.com"); pc == "" {
		t.Fatal("credential was not written to target memory")
	}
	if err := s.Delete("example.com", "admin"); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.List("example.com"); len(list) != 0 {
		t.Fatalf("Delete left %d credentials", len(list))
	}
}

func TestSprayerRespectsPolicy(t *testing.T) {
	s := NewSprayer(nil, intel.LockoutPolicy{MaxAttempts: 2, Window: time.Hour}, func(_ context.Context, _, _, _ string) (bool, error) { return false, nil })
	if _, err := s.Spray(t.Context(), "example.com", []string{"a", "b"}, []string{"p1", "p2"}); err == nil {
		t.Fatal("spray exceeded the policy without an error")
	}
}
