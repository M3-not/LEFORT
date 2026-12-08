package server

import (
	"net/http/httptest"
	"testing"
)

// TestTasksDiffRequiresDatabase verifies the endpoint fails cleanly (503) when
// PostgreSQL is not connected instead of panicking or returning a 500.
func TestTasksDiffRequiresDatabase(t *testing.T) {
	s := &Server{m: &Manager{}}
	rec := httptest.NewRecorder()
	s.tasksDiff(rec, httptest.NewRequest("GET", "/api/tasks/diff?base=1&compare=2", nil))
	if rec.Code != 503 {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}
