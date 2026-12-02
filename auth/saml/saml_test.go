package saml

import (
	"strings"
	"testing"
)

const sample = `<samlp:Response ID="_r1" IssueInstant="2024-01-01T00:00:00Z"><saml:Assertion ID="_a1"><saml:Subject><saml:NameID>alice</saml:NameID></saml:Subject><ds:Signature><ds:SignatureValue>x</ds:SignatureValue></ds:Signature></saml:Assertion></samlp:Response>`

func TestXSWVariants(t *testing.T) {
	vs, err := XSWVariants([]byte(sample))
	if err != nil {
		t.Fatalf("XSWVariants: %v", err)
	}
	if len(vs) != 8 {
		t.Fatalf("got %d variants, want 8", len(vs))
	}
	for _, v := range vs {
		if len(v.XML) == 0 {
			t.Fatalf("variant %s empty", v.Name)
		}
	}
	if vs[0].Name == vs[1].Name {
		t.Fatal("variant names not distinct")
	}
}

func TestDecodePlainXML(t *testing.T) {
	out, err := Decode(sample)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if !strings.Contains(string(out), "Assertion") {
		t.Fatalf("unexpected decode: %q", out)
	}
}

func TestChecksUnsigned(t *testing.T) {
	fs := Checks([]byte(`<Response ID="_r"><Assertion ID="_a"><NameID>x</NameID></Assertion></Response>`))
	found := false
	for _, f := range fs {
		if f.Check == "unsigned" {
			found = true
		}
	}
	if !found {
		t.Fatal("unsigned document not flagged")
	}
}

func TestCommentInjection(t *testing.T) {
	got := CommentInjection("alice", ".evil")
	if !strings.Contains(got, "<!---->") {
		t.Fatalf("missing comment: %q", got)
	}
}
