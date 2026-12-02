package secrets

import (
	"strings"
	"testing"
)

func newDefaultScanner() *Scanner {
	return New(DefaultRules(), nil, 0)
}

func TestDetectsAWSKey(t *testing.T) {
	s := newDefaultScanner()
	ms := s.ScanText("https://example.test/app.js", "body", `var k = "AKIAIOSFODNN7EXAMPLE";`)
	if len(ms) != 1 || ms[0].RuleID != "aws-access-key" {
		t.Fatalf("unexpected matches: %+v", ms)
	}
	if strings.Contains(ms[0].RedactedPreview, "IOSFODNN7EXAMPLE") {
		t.Fatalf("preview leaked the secret: %q", ms[0].RedactedPreview)
	}
}

func TestDetectsJWTAndBasicAuth(t *testing.T) {
	s := newDefaultScanner()
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	ms := s.ScanText("u", "body", "Authorization: Bearer "+jwt)
	var sawJWT, sawBearer bool
	for _, m := range ms {
		if m.RuleID == "jwt" {
			sawJWT = true
		}
		if m.RuleID == "bearer-token" {
			sawBearer = true
		}
	}
	if !sawJWT || !sawBearer {
		t.Fatalf("expected jwt and bearer matches, got %+v", ms)
	}
	ms = s.ScanText("u", "url", "https://user:SuperSecret123@example.test/")
	found := false
	for _, m := range ms {
		if m.RuleID == "basic-auth-url" {
			found = true
			if m.Value != "SuperSecret123" {
				t.Fatalf("basic auth value = %q", m.Value)
			}
		}
	}
	if !found {
		t.Fatalf("expected basic-auth-url match, got %+v", ms)
	}
}

func TestPrivateKeyBlock(t *testing.T) {
	s := newDefaultScanner()
	ms := s.ScanText("u", "body", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
	if len(ms) == 0 || ms[0].RuleID != "private-key-block" {
		t.Fatalf("unexpected matches: %+v", ms)
	}
}

func TestSuppression(t *testing.T) {
	s := New(DefaultRules(), []string{"AKIAIOSFODNN7EXAMPLE"}, 0)
	ms := s.ScanText("u", "body", "AKIAIOSFODNN7EXAMPLE")
	if len(ms) != 0 {
		t.Fatalf("suppressed value was reported: %+v", ms)
	}
}

func TestEntropyGate(t *testing.T) {
	// A low-entropy generic key should be filtered out.
	s := New([]Rule{{ID: "generic", Regex: `key=([A-Za-z0-9]+)`, Group: 1, Entropy: 4.0}}, nil, 0)
	if ms := s.ScanText("u", "body", "key=aaaaaaaaaaaaaaaa"); len(ms) != 0 {
		t.Fatalf("low-entropy value passed: %+v", ms)
	}
	if ms := s.ScanText("u", "body", "key=aB3xK9mQ2pL7vN4z"); len(ms) != 1 {
		t.Fatalf("high-entropy value rejected: %+v", ms)
	}
}

func TestRedact(t *testing.T) {
	if got := Redact("short"); got != "********" {
		t.Fatalf("Redact(short) = %q", got)
	}
	got := Redact("AKIAIOSFODNN7EXAMPLE")
	if strings.Contains(got, "IOSFODNN7EXAMPLE") {
		t.Fatalf("Redact leaked: %q", got)
	}
}

func TestParseRules(t *testing.T) {
	rules, err := ParseRules([]byte(`
rules:
  - id: custom
    description: Custom
    regex: 'TOKEN_[A-Z]{10}'
    severity: high
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].ID != "custom" {
		t.Fatalf("unexpected rules: %+v", rules)
	}
	if _, err := ParseRules([]byte("rules:\n  - id: bad\n    regex: '('\n")); err == nil {
		t.Fatal("expected invalid regex error")
	}
}
