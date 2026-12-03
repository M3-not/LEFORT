package nuclei

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLocateMissing(t *testing.T) {
	r := New(Config{Binary: "definitely-not-a-real-nuclei-binary"})
	r.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	if _, err := r.Locate(); !errors.Is(err, ErrCapabilityMissing) {
		t.Fatalf("Locate() error = %v, want ErrCapabilityMissing", err)
	}
}

func TestLocateConfiguredPathMissing(t *testing.T) {
	r := New(Config{Binary: filepath.Join(t.TempDir(), "nope")})
	if _, err := r.Locate(); !errors.Is(err, ErrCapabilityMissing) {
		t.Fatalf("Locate() error = %v, want ErrCapabilityMissing", err)
	}
}

func TestBuildArgs(t *testing.T) {
	r := New(Config{
		TemplateDir: "/tpl",
		Severities:  []string{"critical", "high"},
		RateLimit:   12,
		Concurrency: 3,
		Proxy:       "http://127.0.0.1:8080",
		UserAgent:   "LEFORT/1.0",
		ExtraArgs:   []string{"-stats"},
	})
	got := strings.Join(r.BuildArgs("/tmp/targets.txt"), " ")
	for _, want := range []string{
		"-jsonl", "-silent", "-t /tpl", "-l /tmp/targets.txt",
		"-severity critical,high", "-rate-limit 12", "-concurrency 3",
		"-proxy http://127.0.0.1:8080", "-H User-Agent: LEFORT/1.0", "-stats",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("BuildArgs() = %q, missing %q", got, want)
		}
	}
}

func TestRunStreamParsesFinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake-nuclei")
	script := `#!/bin/sh
cat >/dev/null
echo '{"template-id":"exposed-panel","info":{"name":"Exposed panel","severity":"medium","tags":["exposure"]},"matched-at":"https://example.test/admin","host":"example.test"}'
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r := New(Config{Binary: bin, Timeout: 10 * time.Second})
	findings, err := r.Run(context.Background(), []string{"https://example.test"})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("Run() returned %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.Source != "nuclei" || f.TemplateID != "exposed-panel" || f.Severity != "medium" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.VulnClass() != "information_disclosure" {
		t.Fatalf("VulnClass() = %q", f.VulnClass())
	}
}
