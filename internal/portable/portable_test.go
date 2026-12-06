package portable

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetect(t *testing.T) {
	dir := t.TempDir()
	if Detect(true, ".") != true {
		t.Fatal("explicit flag must enable portable mode")
	}
	if Detect(false, ".") {
		t.Fatal("go run (baseDir=.) must not auto-enable portable mode")
	}
	if Detect(false, dir) {
		t.Fatal("empty directory must not auto-enable portable mode")
	}
	if err := os.Mkdir(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !Detect(false, dir) {
		t.Fatal("a data/ directory next to the binary must enable portable mode")
	}

	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, markerFile), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !Detect(false, other) {
		t.Fatal("a PORTABLE marker file must enable portable mode")
	}
}

func TestResolveIsFolderContained(t *testing.T) {
	dir := t.TempDir()
	l, err := Resolve(dir)
	if err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(dir)
	if l.Root != abs {
		t.Fatalf("root=%q, want %q", l.Root, abs)
	}
	for name, got := range map[string]string{
		"data":   l.DataDir,
		"config": l.Config,
		"keys":   l.KeyDir,
		"skills": l.SkillDir,
	} {
		if filepath.Dir(got) != abs {
			t.Fatalf("%s path %q is not directly under the root %q", name, got, abs)
		}
	}
	if l.Config != filepath.Join(abs, "config.json") {
		t.Fatalf("config=%q", l.Config)
	}
}

func TestApplyRespectsExplicitEnvAndCreatesDirs(t *testing.T) {
	dir := t.TempDir()
	l, err := Resolve(dir)
	if err != nil {
		t.Fatal(err)
	}
	// An operator-set config path must win over the portable default.
	explicit := filepath.Join(dir, "custom.json")
	t.Setenv("LEFORT_CONFIG", explicit)
	t.Setenv("LEFORT_JWT_KEY_DIR", "")
	t.Setenv("LEFORT_SKILL_DIR", "")

	set, err := l.Apply()
	if err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("LEFORT_CONFIG"); got != explicit {
		t.Fatalf("LEFORT_CONFIG=%q, want the operator override %q", got, explicit)
	}
	for _, name := range set {
		if name == "LEFORT_CONFIG" {
			t.Fatal("Apply overwrote an explicitly set LEFORT_CONFIG")
		}
	}
	if got := os.Getenv("LEFORT_JWT_KEY_DIR"); got != l.KeyDir {
		t.Fatalf("LEFORT_JWT_KEY_DIR=%q, want %q", got, l.KeyDir)
	}
	for _, d := range []string{l.DataDir, l.KeyDir, l.SkillDir} {
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			t.Fatalf("directory %q was not created: %v", d, err)
		}
	}
}
