package intel

import "testing"

func TestInferCWE(t *testing.T) {
	for _, tc := range []struct{ class, title, want string }{
		{"sql_injection", "", "89"},
		{"xss", "", "79"},
		{"", "Reflected XSS in search", "79"},
		{"", "Server-side request forgery via image URL", "918"},
		{"idor", "", "639"},
		{"", "nothing recognisable", ""},
	} {
		if got := InferCWE(tc.class, tc.title, ""); got != tc.want {
			t.Errorf("InferCWE(%q,%q) = %q, want %q", tc.class, tc.title, got, tc.want)
		}
	}
}

func TestCWEID(t *testing.T) {
	for in, want := range map[string]string{
		"CWE-89": "89", "cwe_79": "79", "CWE89": "89", "89": "89", "": "", "abc": "",
	} {
		if got := CWEID(in); got != want {
			t.Errorf("CWEID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCWEInTop25(t *testing.T) {
	if rank := CWEInTop25("CWE-89"); rank != 3 {
		t.Errorf("CWE-89 rank = %d, want 3", rank)
	}
	if rank := CWEInTop25("611"); rank != 0 {
		t.Errorf("CWE-611 rank = %d, want 0 (not in the top 25)", rank)
	}
}

func TestMapOWASP(t *testing.T) {
	got := MapOWASP("sql_injection", "", "", "", "89")
	if len(got) == 0 || got[0].ID != "A03:2021" {
		t.Fatalf("SQL injection mapped to %+v, want A03:2021 first", got)
	}
	ssrf := MapOWASP("ssrf", "", "", "", "")
	found := false
	for _, m := range ssrf {
		if m.ID == "A10:2021" {
			found = true
		}
	}
	if !found {
		t.Errorf("SSRF mapped to %+v, want A10:2021", ssrf)
	}
}

func TestComplianceChecklistNeverClaimsPass(t *testing.T) {
	rows := ComplianceChecklist([]ComplianceInput{
		{Title: "SQL injection in login", VulnClass: "sql_injection", CWE: "89"},
	})
	if len(rows) != len(OWASPTop10)+len(CWETop25) {
		t.Fatalf("checklist has %d rows, want %d", len(rows), len(OWASPTop10)+len(CWETop25))
	}
	failed := 0
	for _, r := range rows {
		switch r.Status {
		case "fail":
			failed++
		case "not-tested":
		default:
			t.Errorf("row %s/%s has status %q, want fail or not-tested", r.Framework, r.ID, r.Status)
		}
	}
	if failed == 0 {
		t.Error("expected at least one failing control")
	}
	if rows[0].ID != "A01:2021" || rows[len(OWASPTop10)].ID != "CWE-79" {
		t.Errorf("checklist order = %s ... %s", rows[0].ID, rows[len(OWASPTop10)].ID)
	}
}
