package grpcprobe

import (
	"bytes"
	"testing"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in, scheme, addr string
		ok               bool
	}{
		{"127.0.0.1:50051", "http", "127.0.0.1:50051", true},
		{"http://example:50051", "http", "example:50051", true},
		{"https://example:443", "https", "example:443", true},
		{"grpcs://example:443", "https", "example:443", true},
		{"ftp://example", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		scheme, addr, err := parseTarget(c.in)
		if c.ok && (err != nil || scheme != c.scheme || addr != c.addr) {
			t.Errorf("parseTarget(%q) = %q,%q,%v", c.in, scheme, addr, err)
		}
		if !c.ok && err == nil {
			t.Errorf("parseTarget(%q) unexpectedly succeeded", c.in)
		}
	}
}

func TestFrameAndFieldEncoding(t *testing.T) {
	f := frame([]byte("abc"))
	if len(f) != 8 || f[0] != 0 || !bytes.Equal(f[5:], []byte("abc")) {
		t.Fatalf("frame = %v", f)
	}
	// field 7, length 0 => 0x3a 0x00
	if got := marshalStringField(7, ""); !bytes.Equal(got, []byte{0x3a, 0x00}) {
		t.Fatalf("field encoding = %v", got)
	}
}

func TestContainsID(t *testing.T) {
	if !containsID(Result{Headers: map[string][]string{"X-Echo": {"abc-123"}}}, "abc-123") {
		t.Fatal("header reflection not detected")
	}
	if !containsID(Result{Body: []byte(`{"id":"abc-123"}`)}, "abc-123") {
		t.Fatal("body reflection not detected")
	}
	if containsID(Result{Body: []byte("nothing")}, "abc-123") {
		t.Fatal("false positive")
	}
}
