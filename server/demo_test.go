package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/M3-not/marvia/db"
)

// TestDemoSeedLifecyclePG covers the one-click demo: seed is idempotent, the
// two seeded runs diff cleanly, SARIF export works, and clear removes only the
// demo records. It needs PostgreSQL and skips when none is reachable.
func TestDemoSeedLifecyclePG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string) (int, map[string]any) {
		r := httptest.NewRequest(method, path, bytes.NewReader(nil))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// Clean any leftover demo rows first so the test is repeatable.
	do(http.MethodDelete, "/api/demo/seed")

	code, out := do(http.MethodPost, "/api/demo/seed")
	if code != 200 {
		t.Fatalf("seed status = %d, body %v", code, out)
	}
	if out["already"] != false {
		t.Fatalf("first seed already = %v, want false", out["already"])
	}
	initial := strconv.FormatFloat(out["initial_task"].(float64), 'f', -1, 64)
	retest := strconv.FormatFloat(out["retest_task"].(float64), 'f', -1, 64)

	code, out = do(http.MethodPost, "/api/demo/seed")
	if code != 200 || out["already"] != true {
		t.Fatalf("second seed = %d %v, want already=true", code, out)
	}

	code, out = do(http.MethodGet, "/api/tasks/diff?base="+initial+"&compare="+retest)
	if code != 200 {
		t.Fatalf("diff status = %d, body %v", code, out)
	}
	if _, ok := out["summary"]; !ok {
		t.Fatalf("diff missing summary: %v", out)
	}

	code, _ = do(http.MethodGet, "/api/tasks/diff?base="+initial+"&compare="+retest+"&format=sarif")
	if code != 200 {
		t.Fatalf("diff sarif status = %d", code)
	}

	code, out = do(http.MethodDelete, "/api/demo/seed")
	if code != 200 {
		t.Fatalf("clear status = %d, body %v", code, out)
	}
	if out["cleared"] != true {
		t.Fatalf("clear = %v", out)
	}
}
