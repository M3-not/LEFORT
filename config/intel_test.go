package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadIntelBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	body := `{"intel":{"nvd_api_key":"k-123","offline":true,"cache_path":"/tmp/c.sqlite","memory_path":"/tmp/m.sqlite"}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEFORT_CONFIG", path)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IntelAPIKey() != "k-123" || !cfg.IntelOffline() {
		t.Errorf("intel = %+v", cfg.Intel)
	}
	if cfg.IntelCachePath() != "/tmp/c.sqlite" || cfg.IntelMemoryPath() != "/tmp/m.sqlite" {
		t.Errorf("paths = %q, %q", cfg.IntelCachePath(), cfg.IntelMemoryPath())
	}
}

func TestLoadWithoutIntelBlockKeepsDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"skill_dir":"/tmp/skills"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEFORT_CONFIG", path)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IntelOffline() || cfg.IntelAPIKey() != "" {
		t.Errorf("intel defaults = %+v, want offline=false and no key", cfg.Intel)
	}
	if !strings.HasSuffix(cfg.IntelCachePath(), filepath.Join("data", "intel", "nvd-cache.sqlite")) {
		t.Errorf("cache path = %q", cfg.IntelCachePath())
	}
	if !strings.HasSuffix(cfg.IntelMemoryPath(), filepath.Join("data", "intel", "engagement-memory.sqlite")) {
		t.Errorf("memory path = %q", cfg.IntelMemoryPath())
	}
}

func TestIntelEnvOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"intel":{"nvd_api_key":"from-file","offline":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEFORT_CONFIG", path)
	t.Setenv("LEFORT_NVD_API_KEY", "from-env")
	t.Setenv("LEFORT_INTEL_OFFLINE", "true")
	t.Setenv("LEFORT_INTEL_CACHE", "/tmp/env-cache.sqlite")
	t.Setenv("LEFORT_INTEL_MEMORY", "/tmp/env-memory.sqlite")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IntelAPIKey() != "from-env" || !cfg.IntelOffline() {
		t.Errorf("env overrides not applied: %+v", cfg.Intel)
	}
	if cfg.IntelCachePath() != "/tmp/env-cache.sqlite" || cfg.IntelMemoryPath() != "/tmp/env-memory.sqlite" {
		t.Errorf("env paths not applied: %q %q", cfg.IntelCachePath(), cfg.IntelMemoryPath())
	}
}
