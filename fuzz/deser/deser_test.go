package deser

import (
	"bytes"
	"strings"
	"testing"
)

func TestDetectMagic(t *testing.T) {
	cases := map[Lang][]byte{
		Java:   {0xAC, 0xED, 0x00, 0x05, 0x01},
		Python: {0x80, 0x04, 0x01},
		Ruby:   {0x04, 0x08, 0x01},
		PHP:    []byte("O:8:\"x\":0:{}"),
	}
	for lang, body := range cases {
		got := Detect("", body)
		found := false
		for _, l := range got {
			if l == lang {
				found = true
			}
		}
		if !found {
			t.Errorf("%s not detected in %v", lang, got)
		}
	}
}

func TestDetectContentType(t *testing.T) {
	got := Detect("application/x-java-serialized-object", nil)
	if len(got) != 1 || got[0] != Java {
		t.Fatalf("got %v", got)
	}
}

func TestGadgetOOBEncoding(t *testing.T) {
	cb := "http://oob.example/abc"
	for _, lang := range []Lang{Java, PHP, Python, Ruby, DotNet} {
		payload := EncodeOOB(lang, cb)
		if !bytes.Contains(payload, []byte(cb)) {
			t.Errorf("%s payload missing callback URL: %q", lang, payload)
		}
		if len(payload) == 0 {
			t.Errorf("%s empty payload", lang)
		}
	}
}

func TestJavaGadgets(t *testing.T) {
	gs := JavaGadgets("http://oob.example/x")
	if len(gs) < 3 {
		t.Fatalf("got %d java gadgets", len(gs))
	}
	for _, g := range gs {
		if !bytes.HasPrefix(g.Payload, []byte{0xAC, 0xED, 0x00, 0x05}) {
			t.Errorf("%s missing java magic", g.Name)
		}
		if !strings.Contains(g.Note, "OOB") {
			t.Errorf("%s not marked confirm-only", g.Name)
		}
	}
}
