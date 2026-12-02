package uapool

import (
	"net/http"
	"net/url"
	"testing"
)

func TestPerRequestRotates(t *testing.T) {
	p := New([]Entry{{UA: "a"}, {UA: "b"}, {UA: "c"}}, PerRequest, false)
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		seen[p.For("example.test")] = true
	}
	if len(seen) != 3 {
		t.Fatalf("expected all 3 UAs to rotate, saw %v", seen)
	}
}

func TestStickyPerHost(t *testing.T) {
	p := New([]Entry{{UA: "a"}, {UA: "b"}, {UA: "c"}}, PerHostSession, true)
	first := p.ForSession("host1", "s1")
	for i := 0; i < 10; i++ {
		if got := p.ForSession("host1", "s1"); got != first {
			t.Fatalf("sticky UA changed: %q != %q", got, first)
		}
	}
}

func TestWeightedReturnsPoolMembers(t *testing.T) {
	p := New([]Entry{{UA: "a", Weight: 10}, {UA: "b", Weight: 1}}, Weighted, false)
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		ua := p.For("")
		if ua != "a" && ua != "b" {
			t.Fatalf("unexpected UA %q", ua)
		}
		seen[ua] = true
	}
	if len(seen) != 2 {
		t.Fatalf("weighted pool never produced both entries: %v", seen)
	}
}

func TestApplySetsHeader(t *testing.T) {
	p := New([]Entry{{UA: "agent"}}, PerRequest, false)
	req := &http.Request{Header: http.Header{}, URL: &url.URL{Host: "example.test"}}
	p.Apply(req)
	if req.Header.Get("User-Agent") != "agent" {
		t.Fatalf("UA = %q", req.Header.Get("User-Agent"))
	}
	// An existing UA is never overwritten.
	req2 := &http.Request{Header: http.Header{"User-Agent": {"custom"}}, URL: &url.URL{Host: "example.test"}}
	p.Apply(req2)
	if req2.Header.Get("User-Agent") != "custom" {
		t.Fatalf("existing UA overwritten: %q", req2.Header.Get("User-Agent"))
	}
}

func TestParseStrategy(t *testing.T) {
	if ParseStrategy("weighted") != Weighted || ParseStrategy("per_host_session") != PerHostSession || ParseStrategy("bogus") != PerRequest {
		t.Fatal("unexpected strategy mapping")
	}
}
