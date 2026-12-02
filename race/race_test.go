package race

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestNormalizeConcurrency(t *testing.T) {
	if NormalizeConcurrency(1) != 2 || NormalizeConcurrency(100) != 50 || NormalizeConcurrency(10) != 10 {
		t.Fatal("concurrency clamp wrong")
	}
}

func TestBuildBurst(t *testing.T) {
	b, err := BuildBurst(http.MethodPost, "http://example.com/coupon", http.Header{"X": []string{"1"}}, []byte("qty=1"), 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Requests) != 8 {
		t.Fatalf("got %d requests, want 8", len(b.Requests))
	}
	// Reading the body must block at the final byte until Release.
	done := make(chan string, 1)
	go func() {
		body, _ := io.ReadAll(b.Requests[0].Body)
		done <- string(body)
	}()
	select {
	case <-done:
		t.Fatal("body completed before barrier release")
	case <-time.After(30 * time.Millisecond):
	}
	b.Barrier.Release()
	select {
	case got := <-done:
		if got != "qty=1" {
			t.Fatalf("body = %q, want qty=1", got)
		}
	case <-time.After(time.Second):
		t.Fatal("body did not complete after release")
	}
}

func TestBarrierContext(t *testing.T) {
	b := NewBarrier()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := b.Wait(ctx); err == nil {
		t.Fatal("expected context error")
	}
}

func TestDetectSignals(t *testing.T) {
	rs := []Response{
		{Status: 201, Body: `{"id":1,"balance":100}`},
		{Status: 201, Body: `{"id":2,"balance":100}`},
		{Status: 500, Body: "error"},
	}
	sigs := Detect(rs)
	kinds := map[string]bool{}
	for _, s := range sigs {
		kinds[s.Kind] = true
		if len(s.ATTACK) == 0 {
			t.Fatalf("signal %s missing ATT&CK tags", s.Kind)
		}
	}
	for _, want := range []string{"inconsistent_state", "duplicate_creation", "partial_write", "divergent_content"} {
		if !kinds[want] {
			t.Errorf("missing signal %q", want)
		}
	}
}
