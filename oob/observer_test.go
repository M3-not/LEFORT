package oob

import (
	"net/http"
	"testing"
)

// TestHitObserverSeesStoredHit verifies the observer fires once per stored hit,
// after the hit is recorded, with the registration and the stored hit.
func TestHitObserverSeesStoredHit(t *testing.T) {
	s, _ := newTestServer(t, nil)
	reg, err := s.Register(Registration{TestID: "42", Purpose: "grpc-oob"})
	if err != nil {
		t.Fatal(err)
	}
	var gotReg Registration
	var gotHit Hit
	calls := 0
	s.SetHitObserver(func(r Registration, h Hit) {
		calls++
		gotReg, gotHit = r, h
	})
	rec := do(s.Handler(), http.MethodGet, "/c/"+reg.Token+"/probe", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("capture status = %d, want 200", rec.Code)
	}
	if calls != 1 {
		t.Fatalf("observer calls = %d, want 1", calls)
	}
	if gotReg.TestID != "42" || gotReg.Purpose != "grpc-oob" {
		t.Errorf("observer registration = %+v", gotReg)
	}
	if gotHit.Token != reg.Token || gotHit.Method != http.MethodGet || gotHit.Path != "/c/"+reg.Token+"/probe" {
		t.Errorf("observer hit = %+v", gotHit)
	}
	if gotHit.ID == "" || gotHit.ReceivedAt.IsZero() {
		t.Errorf("observer hit missing id/timestamp: %+v", gotHit)
	}
}

// TestHitObserverNotCalledForUnknownToken ensures a rejected callback never
// reaches the observer.
func TestHitObserverNotCalledForUnknownToken(t *testing.T) {
	s, _ := newTestServer(t, nil)
	calls := 0
	s.SetHitObserver(func(Registration, Hit) { calls++ })
	rec := do(s.Handler(), http.MethodGet, "/c/does-not-exist/probe", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("capture status = %d, want 404", rec.Code)
	}
	if calls != 0 {
		t.Fatalf("observer calls = %d, want 0 for an unknown token", calls)
	}
}
