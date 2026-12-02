package yamltpl

import "testing"

func TestParseValidates(t *testing.T) {
	_, err := Parse([]byte("id: x\ninfo:\n  name: X\n"))
	if err == nil {
		t.Fatal("expected error for template without requests")
	}
	tpl, err := Parse([]byte(`
id: test
info:
  name: Test
  severity: medium
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
`))
	if err != nil {
		t.Fatal(err)
	}
	if tpl.ID != "test" || tpl.Info.Severity != "medium" {
		t.Fatalf("unexpected template: %+v", tpl)
	}
}

func TestBuiltinsParse(t *testing.T) {
	tpls, err := Builtins()
	if err != nil {
		t.Fatal(err)
	}
	if len(tpls) < 3 {
		t.Fatalf("expected starter templates, got %d", len(tpls))
	}
	for _, tpl := range tpls {
		if err := tpl.Validate(); err != nil {
			t.Errorf("builtin %s invalid: %v", tpl.ID, err)
		}
	}
}
