package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intel"
)

const oneShotSpec = `{"openapi":"3.0.0","info":{"title":"Demo","version":"1.0"},
 "servers":[{"url":"https://api.test"}],
 "paths":{"/items/{id}":{"get":{"operationId":"getItem","parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]}}}}`

func TestRunOpenAPIMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.json")
	if err := os.WriteFile(path, []byte(oneShotSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := runOpenAPIMode(context.Background(), path, false, &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr=%s", code, errb.String())
	}
	got := out.String()
	for _, want := range []string{"Demo", "endpoints: 1", "GET", "/items/{id}", "Structured targets:", "GET https://api.test/items/{id}"} {
		if !strings.Contains(got, want) {
			t.Fatalf("output missing %q:\n%s", want, got)
		}
	}
}

func TestRunOpenAPIModeJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.json")
	if err := os.WriteFile(path, []byte(oneShotSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := runOpenAPIMode(context.Background(), path, true, &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr=%s", code, errb.String())
	}
	var spec intel.Spec
	if err := json.Unmarshal(out.Bytes(), &spec); err != nil {
		t.Fatalf("decode spec: %v\n%s", err, out.String())
	}
	if len(spec.Endpoints) != 1 || spec.Endpoints[0].OperationID != "getItem" {
		t.Fatalf("endpoints = %+v", spec.Endpoints)
	}
}

func TestRunResumeMode(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mem.sqlite")
	mem, err := intel.OpenMemory(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := mem.RecordConfirmedVuln(ctx, "eng-1", "api.example.test", "CVE-2021-44228", "log4shell"); err != nil {
		t.Fatal(err)
	}
	mem.Close()

	var out, errb bytes.Buffer
	if code := runResumeMode(ctx, "eng-1", "", dbPath, false, &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr=%s", code, errb.String())
	}
	got := out.String()
	if !strings.Contains(got, "CVE-2021-44228") || !strings.Contains(got, "api.example.test") {
		t.Fatalf("resume output missing stored fact:\n%s", got)
	}
}

func TestRunResumeModeMissingDB(t *testing.T) {
	// A regular file where a directory is expected makes MkdirAll fail, so the
	// memory store cannot open.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := runResumeMode(context.Background(), "eng-1", "", filepath.Join(blocker, "mem.sqlite"), false, &out, &errb)
	if code == 0 {
		t.Fatalf("expected a non-zero exit for an unopenable memory database")
	}
}
