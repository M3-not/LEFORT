package planner

import (
	"context"
	"path/filepath"
	"testing"
)

type fakeLLM struct {
	resp string
	n    int
}

func (f *fakeLLM) Complete(context.Context, string, string) (string, error) {
	f.n++
	return f.resp, nil
}

func TestRankSortsAndThresholds(t *testing.T) {
	llm := &fakeLLM{resp: `[{"title":"low","exploitability":0.2,"impact":0.2,"reachability":0.2,"confidence":0.9},{"title":"high","exploitability":0.9,"impact":0.9,"reachability":0.9,"confidence":0.9},{"title":"unsure","exploitability":1,"impact":1,"reachability":1,"confidence":0.1}]`}
	s := New(llm, 3, 0.5)
	paths, err := s.Rank(context.Background(), Input{Assets: []string{"a"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 3 {
		t.Fatalf("got %d paths", len(paths))
	}
	if paths[0].Title != "unsure" {
		t.Fatalf("top path = %q, want unsure (highest raw score)", paths[0].Title)
	}
	if !paths[0].NeedsReview {
		t.Fatal("low-confidence path should need review")
	}
	if paths[1].Title != "high" {
		t.Fatalf("second path = %q, want high", paths[1].Title)
	}
}

func TestDisabled(t *testing.T) {
	s := New(&fakeLLM{}, 3, 0.5)
	s.Disabled = true
	paths, err := s.Rank(context.Background(), Input{})
	if err != nil || paths != nil {
		t.Fatalf("disabled scorer returned %v/%v", paths, err)
	}
}

func TestMaxCalls(t *testing.T) {
	s := New(&fakeLLM{resp: `[]`}, 1, 0.5)
	if _, err := s.Rank(context.Background(), Input{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rank(context.Background(), Input{}); err == nil {
		t.Fatal("expected max-calls error")
	}
}

func TestPersistLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	paths := []Path{{ID: "p1", Title: "x", Score: 0.5}}
	if err := Persist(path, paths); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "p1" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}
