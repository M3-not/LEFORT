package envcompat

import "testing"

func TestPromoteCopiesMarviaToLegacy(t *testing.T) {
	set := map[string]string{}
	legacy := promote([]string{
		"MARVIA_BUDGET_TOKENS=1000",
		"MARVIA_OOB_BASE_URL=https://oob.example",
		"MARVIA_EMPTY=",
		"PATH=/usr/bin",
	}, func(k, v string) error { set[k] = v; return nil })
	if legacy {
		t.Fatal("legacySeen should be false when only MARVIA_ vars are present")
	}
	if set["LEFORT_BUDGET_TOKENS"] != "1000" {
		t.Fatalf("LEFORT_BUDGET_TOKENS = %q", set["LEFORT_BUDGET_TOKENS"])
	}
	if set["LEFORT_OOB_BASE_URL"] != "https://oob.example" {
		t.Fatalf("LEFORT_OOB_BASE_URL = %q", set["LEFORT_OOB_BASE_URL"])
	}
	if _, ok := set["LEFORT_EMPTY"]; ok {
		t.Fatal("empty MARVIA_ value must not clobber the legacy alias")
	}
}

func TestPromoteMarviaWinsOverLegacy(t *testing.T) {
	set := map[string]string{}
	legacy := promote([]string{
		"LEFORT_BUDGET_TOKENS=5",
		"MARVIA_BUDGET_TOKENS=99",
	}, func(k, v string) error { set[k] = v; return nil })
	if !legacy {
		t.Fatal("legacySeen should be true when a LEFORT_ var is present")
	}
	if set["LEFORT_BUDGET_TOKENS"] != "99" {
		t.Fatalf("MARVIA_ must win: LEFORT_BUDGET_TOKENS = %q", set["LEFORT_BUDGET_TOKENS"])
	}
}

func TestPromoteIgnoresUnrelated(t *testing.T) {
	set := map[string]string{}
	if promote([]string{"PATH=/usr/bin", "HOME=/root"}, func(k, v string) error { set[k] = v; return nil }) {
		t.Fatal("no legacy vars present")
	}
	if len(set) != 0 {
		t.Fatalf("unrelated vars must be ignored, got %v", set)
	}
}
