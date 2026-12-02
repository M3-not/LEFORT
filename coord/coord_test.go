package coord

import (
	"context"
	"testing"
	"time"
)

func TestAssetQueueDedupesAndClaims(t *testing.T) {
	q := NewAssetQueue()
	if !q.Push(Asset{ID: "a", Value: "a"}) || q.Push(Asset{ID: "a", Value: "a"}) {
		t.Fatal("duplicate push was not rejected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	a, ok := q.Pop(ctx)
	if !ok || a.ID != "a" {
		t.Fatalf("Pop = %+v ok=%v", a, ok)
	}
	if q.Len() != 0 {
		t.Fatalf("queue length = %d", q.Len())
	}
}

func TestResultBusDedupes(t *testing.T) {
	b := NewResultBus(nil, NewProgressBoard())
	f := Finding{Key: "k", Name: "n", Target: "t"}
	if !b.Publish(context.Background(), f) {
		t.Fatal("first publish rejected")
	}
	if b.Publish(context.Background(), f) {
		t.Fatal("duplicate publish accepted")
	}
	if len(b.Findings()) != 1 {
		t.Fatalf("findings = %+v", b.Findings())
	}
}
