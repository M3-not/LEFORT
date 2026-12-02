package proto

import (
	"bytes"
	"testing"
)

func TestAppendVarint(t *testing.T) {
	cases := map[uint64][]byte{
		0:   {0x00},
		1:   {0x01},
		127: {0x7f},
		128: {0x80, 0x01},
		300: {0xac, 0x02},
	}
	for v, want := range cases {
		if got := AppendVarint(nil, v); !bytes.Equal(got, want) {
			t.Errorf("varint(%d) = %x, want %x", v, got, want)
		}
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	payload := Encode([]Field{
		{Number: 1, Wire: LengthDelim, Value: "hello"},
		{Number: 2, Wire: Varint, Value: uint64(42)},
		{Number: 3, Wire: Fixed32, Value: uint32(7)},
	})
	fields, err := ParseFields(payload)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(fields) != 3 {
		t.Fatalf("got %d fields, want 3", len(fields))
	}
	if fields[0].Value != "hello" || fields[1].Value != uint64(42) || fields[2].Value != uint32(7) {
		t.Fatalf("round-trip mismatch: %+v", fields)
	}
}

func TestEncodeMessage(t *testing.T) {
	b := EncodeMessage(map[int]any{1: "x", 2: 5, 3: true})
	fields, err := ParseFields(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(fields) != 3 {
		t.Fatalf("got %d fields, want 3", len(fields))
	}
}

func TestFuzzCases(t *testing.T) {
	cases := FuzzCases(50)
	if len(cases) != 6 {
		t.Fatalf("got %d cases, want 6", len(cases))
	}
	names := map[string]bool{}
	for _, c := range cases {
		names[c.Name] = true
	}
	for _, want := range []string{"type_confusion", "required_omitted", "deep_nesting", "large_repeated", "field_zero", "reserved_field"} {
		if !names[want] {
			t.Errorf("missing fuzz case %q", want)
		}
	}
}
