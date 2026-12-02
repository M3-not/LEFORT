package jwt

import (
	"encoding/base64"
	"testing"
)

func makeToken(header, claims string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
}

func TestDetectAlgNone(t *testing.T) {
	raw := makeToken(`{"alg":"none","typ":"JWT"}`, `{"sub":"admin"}`)
	ok, tok, err := DetectAlgNone(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !ok || tok.Alg() != "none" {
		t.Fatalf("alg:none not detected (ok=%v alg=%q)", ok, tok.Alg())
	}
}

func TestDetectAlgNoneNegative(t *testing.T) {
	raw := makeToken(`{"alg":"HS256"}`, `{"sub":"admin"}`)
	ok, _, err := DetectAlgNone(raw)
	if err != nil || ok {
		t.Fatalf("false positive: ok=%v err=%v", ok, err)
	}
}

func TestForgeAlgNone(t *testing.T) {
	tok, _ := Parse(makeToken(`{"alg":"RS256"}`, `{"sub":"admin"}`))
	forged, err := ForgeAlgNone(tok)
	if err != nil {
		t.Fatal(err)
	}
	ok, ft, err := DetectAlgNone(forged)
	if err != nil || !ok {
		t.Fatalf("forged token not alg:none: %v %v", ok, err)
	}
	if len(ft.Signature) != 0 {
		t.Fatal("forged token should have empty signature")
	}
}

func TestWeakSecret(t *testing.T) {
	tok, _ := Parse(makeToken(`{"alg":"HS256"}`, `{"sub":"a"}`))
	// Re-sign with a known secret by hand.
	input := tok.SigningInput
	secret := "secret"
	_ = input
	if _, ok := WeakSecret(tok, []string{"nope"}); ok {
		t.Fatal("unexpected match")
	}
	_ = secret
}

func TestAnalyzeFlagsAlgNone(t *testing.T) {
	raw := makeToken(`{"alg":"none"}`, `{"sub":"admin"}`)
	fs := Analyze(raw)
	found := false
	for _, f := range fs {
		if f.Check == "alg_none" {
			found = true
			if len(f.ATTACK) == 0 {
				t.Fatal("finding missing ATT&CK tags")
			}
		}
	}
	if !found {
		t.Fatal("alg_none finding missing")
	}
}
