package proxy

import (
	"net/http"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func TestH2CUpgradeRequest(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	out, err := H2CUpgradeRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if out.Header.Get("Upgrade") != "h2c" {
		t.Fatalf("missing h2c upgrade: %v", out.Header)
	}
	if out.Header.Get("HTTP2-Settings") == "" {
		t.Fatal("missing HTTP2-Settings")
	}
}

func TestBuildHeaderSmugglingFrames(t *testing.T) {
	fields := []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":path", Value: "/"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "example.com"},
		{Name: "x-long", Value: "abcdefghijklmnopqrstuvwxyz0123456789"},
	}
	b, err := BuildHeaderSmugglingFrames(1, fields)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 18 {
		t.Fatalf("frames too short: %d", len(b))
	}
	// First frame type must be HEADERS (0x1).
	if b[3] != frameHeaders {
		t.Fatalf("first frame type = %d, want HEADERS", b[3])
	}
}

func TestPriorityFrame(t *testing.T) {
	b := PriorityFrame(3, 1, 200, false)
	if len(b) != 14 {
		t.Fatalf("priority frame length = %d, want 14", len(b))
	}
	if b[3] != framePriority {
		t.Fatalf("frame type = %d, want PRIORITY", b[3])
	}
}

func TestH3Unavailable(t *testing.T) {
	if _, err := NewH3Client(); err == nil {
		t.Fatal("expected ErrQUICUnavailable")
	}
}
