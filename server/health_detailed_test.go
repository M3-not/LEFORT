package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// TestHealthDetailedWithoutDatabase exercises the handler on a server with no
// manager: every subsystem must report a structured, non-panicking status and
// the database must be reported as not connected rather than crashing.
func TestHealthDetailedWithoutDatabase(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.healthDetailed(rec, httptest.NewRequest("GET", "/api/health/detailed", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, key := range []string{"runtime", "database", "proxy", "oob", "llm_pool"} {
		if _, ok := body[key].(map[string]any); !ok {
			t.Errorf("missing object %q in %v", key, body)
		}
	}
	db, _ := body["database"].(map[string]any)
	if db["connected"] != false {
		t.Errorf("database.connected = %v, want false", db["connected"])
	}
	if db["mode"] != "external" {
		t.Errorf("database.mode = %v, want external", db["mode"])
	}
	oob, _ := body["oob"].(map[string]any)
	if oob["fail_closed"] != true {
		t.Errorf("oob.fail_closed = %v, want true when unconfigured", oob["fail_closed"])
	}
	rt, _ := body["runtime"].(map[string]any)
	if rt["rsi_mode"] == nil || rt["go_version"] == nil {
		t.Errorf("runtime missing fields: %v", rt)
	}
}

func TestDBModeFromEnv(t *testing.T) {
	t.Setenv("LEFORT_DB_MODE", "")
	if got := dbMode(); got != "external" {
		t.Fatalf("dbMode() = %q, want external", got)
	}
	t.Setenv("LEFORT_DB_MODE", "portable-embedded")
	if got := dbMode(); got != "portable-embedded" {
		t.Fatalf("dbMode() = %q, want portable-embedded", got)
	}
}
