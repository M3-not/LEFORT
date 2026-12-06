// Package portable resolves the folder-contained ("portable") run layout: one
// directory next to the executable that holds the binary, the embedded UI, the
// config file, the key material, the skills, and the data directory. It never
// reads or writes absolute paths from configuration; every path is derived from
// the executable's directory at runtime.
package portable

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// markerFile, when present next to the executable, opts a distributed build into
// portable mode without requiring the --portable flag.
const markerFile = "PORTABLE"

// Layout is the resolved set of paths for a folder-contained run.
type Layout struct {
	Root     string
	DataDir  string
	Config   string
	KeyDir   string
	SkillDir string
}

// Detect reports whether portable mode should be enabled. explicit forces it on.
// Auto-detection only applies to a distributed binary (baseDir is the executable
// directory, not "." as `go run` reports), and triggers when a data/ directory or
// a PORTABLE marker file sits next to the binary.
func Detect(explicit bool, baseDir string) bool {
	if explicit {
		return true
	}
	if baseDir == "" || baseDir == "." {
		return false
	}
	if fi, err := os.Stat(filepath.Join(baseDir, "data")); err == nil && fi.IsDir() {
		return true
	}
	if _, err := os.Stat(filepath.Join(baseDir, markerFile)); err == nil {
		return true
	}
	return false
}

// Resolve builds the layout rooted at baseDir (made absolute). It touches neither
// the environment nor the filesystem, so it is safe to call before any store
// opens and easy to unit-test.
func Resolve(baseDir string) (Layout, error) {
	if strings.TrimSpace(baseDir) == "" {
		return Layout{}, fmt.Errorf("portable: empty base directory")
	}
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return Layout{}, fmt.Errorf("portable: resolve base directory: %w", err)
	}
	return Layout{
		Root:     abs,
		DataDir:  filepath.Join(abs, "data"),
		Config:   filepath.Join(abs, "config.json"),
		KeyDir:   filepath.Join(abs, "keys"),
		SkillDir: filepath.Join(abs, "skills"),
	}, nil
}

// Apply points the process at the portable layout and creates the directories.
// An environment variable the operator already set wins, so an explicit override
// is never silently replaced. It returns the names of the variables it set.
func (l Layout) Apply() ([]string, error) {
	var set []string
	setIfUnset := func(key, value string) {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return
		}
		if err := os.Setenv(key, value); err == nil {
			set = append(set, key)
		}
	}
	setIfUnset("LEFORT_CONFIG", l.Config)
	setIfUnset("LEFORT_JWT_KEY_DIR", l.KeyDir)
	setIfUnset("LEFORT_SKILL_DIR", l.SkillDir)
	for _, dir := range []string{l.DataDir, l.KeyDir, l.SkillDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return set, fmt.Errorf("portable: create %s: %w", dir, err)
		}
	}
	return set, nil
}
