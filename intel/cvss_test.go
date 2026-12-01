package intel

import (
	"math"
	"testing"
)

// TestBaseScoreKnownVectors checks the scorer against vectors whose scores are
// published in the CVSS v3.1 specification and NVD.
func TestBaseScoreKnownVectors(t *testing.T) {
	for _, tc := range []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8}, // typical RCE
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1}, // reflected XSS
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8}, // local privesc
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9}, // hard-to-reach disclosure
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8}, // authenticated RCE
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
		{"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8}, // v3.0 prefix accepted
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},          // prefix optional
	} {
		v, err := ParseVector(tc.vector)
		if err != nil {
			t.Fatalf("%s: %v", tc.vector, err)
		}
		if got := v.BaseScore(); math.Abs(got-tc.want) > 1e-9 {
			t.Errorf("%s: score = %.1f, want %.1f", tc.vector, got, tc.want)
		}
	}
}

func TestParseVectorRejectsMalformed(t *testing.T) {
	for _, s := range []string{
		"",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",     // missing A
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // bad value
		"CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AVN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	} {
		if _, err := ParseVector(s); err == nil {
			t.Errorf("ParseVector(%q) = nil error, want failure", s)
		}
	}
}

func TestSeverityLabelBoundaries(t *testing.T) {
	for _, tc := range []struct {
		score float64
		want  string
	}{
		{0, SeverityNone}, {0.1, SeverityLow}, {3.9, SeverityLow},
		{4.0, SeverityMedium}, {6.9, SeverityMedium},
		{7.0, SeverityHigh}, {8.9, SeverityHigh},
		{9.0, SeverityCritical}, {10.0, SeverityCritical},
	} {
		if got := SeverityLabel(tc.score); got != tc.want {
			t.Errorf("SeverityLabel(%v) = %q, want %q", tc.score, got, tc.want)
		}
	}
}

func TestHeuristicVectorReadsFindingText(t *testing.T) {
	v, matches := HeuristicVector("sql_injection", "SQL injection in /login",
		"An unauthenticated remote attacker can read the users table and modify rows.",
		"curl -s 'https://target/login?u=admin%27--' returns 200 with the admin row")
	if matches == 0 {
		t.Fatal("expected indicators to match")
	}
	if v.AV != AVNetwork {
		t.Errorf("AV = %s, want network", v.AV)
	}
	if v.PR != PRNone {
		t.Errorf("PR = %s, want none (unauthenticated)", v.PR)
	}
	if v.C != ImpactHigh || v.I != ImpactHigh {
		t.Errorf("C/I = %s/%s, want high/high", v.C, v.I)
	}
	if score := v.BaseScore(); score < 8.0 {
		t.Errorf("base score = %.1f, want >= 8.0 for unauthenticated SQLi", score)
	}
}

func TestHeuristicVectorLocalInfoLeakIsLower(t *testing.T) {
	remote, _ := HeuristicVector("rce", "Remote code execution", "unauthenticated network endpoint", "")
	local, _ := HeuristicVector("information_disclosure", "Version disclosure",
		"The server banner reveals the framework version.", "")
	if local.BaseScore() >= remote.BaseScore() {
		t.Errorf("local info leak (%.1f) should score below remote RCE (%.1f)", local.BaseScore(), remote.BaseScore())
	}
}

func TestScoreFindingConfidence(t *testing.T) {
	empty := ScoreFinding("", "", "", "")
	if empty.Confidence != ConfidenceLow {
		t.Errorf("empty finding confidence = %q, want low", empty.Confidence)
	}
	rich := ScoreFinding("sql_injection", "SQL injection in the login form",
		"An unauthenticated remote attacker can read and modify the users table through the login endpoint.",
		"curl -s https://target/login?u=admin%27-- returns 200 with the admin row and the password hash")
	if rich.Confidence != ConfidenceHigh {
		t.Errorf("detailed finding confidence = %q, want high", rich.Confidence)
	}
	if rich.Severity != SeverityLabel(rich.BaseScore) {
		t.Errorf("severity %q does not match score %.1f", rich.Severity, rich.BaseScore)
	}
}

func TestScoreIsDeterministic(t *testing.T) {
	a := ScoreFinding("xss", "Stored XSS", "A victim must click the profile link.", "payload in bio field")
	b := ScoreFinding("xss", "Stored XSS", "A victim must click the profile link.", "payload in bio field")
	if a.VectorStr != b.VectorStr || a.BaseScore != b.BaseScore {
		t.Fatalf("scoring is not deterministic: %+v vs %+v", a, b)
	}
}

func TestParseScore(t *testing.T) {
	s, err := ParseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if err != nil {
		t.Fatal(err)
	}
	if s.BaseScore != 9.8 || s.Severity != SeverityCritical {
		t.Errorf("got %.1f/%s, want 9.8/critical", s.BaseScore, s.Severity)
	}
	if _, err := ParseScore("nonsense"); err == nil {
		t.Error("expected error for a non-vector")
	}
}
