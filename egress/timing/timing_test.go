package timing

import (
	"context"
	"testing"
	"time"
)

func TestUniformJitterInBounds(t *testing.T) {
	e := New(Config{Distribution: Uniform, Min: 10 * time.Millisecond, Max: 50 * time.Millisecond})
	for i := 0; i < 1000; i++ {
		d := e.NextDelay()
		if d < 10*time.Millisecond || d > 50*time.Millisecond {
			t.Fatalf("uniform delay out of bounds: %v", d)
		}
	}
}

func TestGaussianJitterInBounds(t *testing.T) {
	e := New(Config{Distribution: Gaussian, Min: 10 * time.Millisecond, Max: 50 * time.Millisecond})
	for i := 0; i < 1000; i++ {
		d := e.NextDelay()
		if d < 10*time.Millisecond || d > 50*time.Millisecond {
			t.Fatalf("gaussian delay out of bounds: %v", d)
		}
	}
}

func TestExponentialJitterInBounds(t *testing.T) {
	e := New(Config{Distribution: Exponential, Min: time.Millisecond, Max: 100 * time.Millisecond})
	for i := 0; i < 1000; i++ {
		d := e.NextDelay()
		if d < time.Millisecond || d > 100*time.Millisecond {
			t.Fatalf("exponential delay out of bounds: %v", d)
		}
	}
}

func TestPlanBatchesCoversTotal(t *testing.T) {
	e := New(Config{Window: time.Hour, BatchSize: 30})
	batches := e.PlanBatches(100)
	sum := 0
	for _, b := range batches {
		sum += b.Size
	}
	if sum != 100 {
		t.Fatalf("batches cover %d, want 100", sum)
	}
	if len(batches) != 4 {
		t.Fatalf("got %d batches, want 4", len(batches))
	}
}

func TestWaitHonoursContext(t *testing.T) {
	e := New(Config{Min: time.Hour, Max: time.Hour, PerHostRPS: 1, Burst: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := e.Wait(ctx, "example.com"); err == nil {
		t.Fatal("expected context error")
	}
}

func TestDecoyMixer(t *testing.T) {
	e := New(Config{DecoyRate: 1})
	if !e.ShouldDecoy() {
		t.Fatal("rate 1 should always decoy")
	}
	if p := e.DecoyPath(); p == "" {
		t.Fatal("empty decoy path")
	}
}
