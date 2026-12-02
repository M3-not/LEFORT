package fuzz

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInjectJSON(t *testing.T) {
	bodies := InjectJSON([]byte(`{"user":{"name":"bob"},"tags":["a"]}`), "")
	if len(bodies) != len(PrototypePollutionPayloads("")) {
		t.Fatalf("got %d bodies", len(bodies))
	}
	for _, b := range bodies {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if _, ok := m["__proto__"]; !ok {
			if _, ok := m["constructor"]; !ok {
				if _, ok := m["constructor.prototype"]; !ok {
					if _, ok := m["__proto__[polluted]"]; !ok {
						if _, ok := m["__proto__.polluted"]; !ok {
							t.Fatalf("no pollution key in %s", b)
						}
					}
				}
			}
		}
	}
}

func TestInjectQuery(t *testing.T) {
	us := InjectQuery("https://app.example/api?x=1", "https://oob.example/cb")
	if len(us) == 0 {
		t.Fatal("no query variants")
	}
	if !strings.Contains(us[0].RawQuery, "__proto__") {
		t.Fatalf("query not injected: %q", us[0].RawQuery)
	}
}

func TestMassAssignment(t *testing.T) {
	m := MassAssignment{Documented: []string{"name", "email"}}
	got := m.Undocumented([]string{"name", "email", "is_admin", "role"})
	if len(got) != 2 {
		t.Fatalf("got %v, want 2 undocumented", got)
	}
}

func TestDiffParams(t *testing.T) {
	undoc, missing := DiffParams([]string{"a", "b"}, []string{"a", "c"})
	if len(undoc) != 1 || undoc[0] != "c" {
		t.Fatalf("undocumented = %v", undoc)
	}
	if len(missing) != 1 || missing[0] != "b" {
		t.Fatalf("missing = %v", missing)
	}
}
