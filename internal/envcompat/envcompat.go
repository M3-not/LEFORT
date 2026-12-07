// Package envcompat makes the MARVIA_ environment prefix primary while
// keeping the deprecated LEFORT_ names working.
//
// The codebase historically read every setting through os.Getenv("LEFORT_...").
// Rather than rewrite dozens of call sites and risk a missed one, Promote
// copies each non-empty MARVIA_* value onto its LEFORT_* counterpart before any
// configuration is read. MARVIA_ therefore wins when both are set, LEFORT_
// keeps working, and a single deprecation warning is logged when any legacy
// name is present. This is the documented compatibility alias.
package envcompat

import (
	"log/slog"
	"os"
	"strings"
	"sync"
)

const (
	primary = "MARVIA_"
	legacy  = "LEFORT_"
)

var once sync.Once

// Promote copies non-empty MARVIA_* variables onto their LEFORT_* aliases and
// logs one deprecation warning if any legacy LEFORT_* variable was set. It is
// idempotent and safe to call from every entry point.
func Promote() {
	once.Do(func() {
		if promote(os.Environ(), os.Setenv) {
			slog.Warn("LEFORT_* environment variables are deprecated; switch to MARVIA_*. Legacy names still work as aliases.")
		}
	})
}

// promote applies the MARVIA_->LEFORT_ mapping over env and reports whether any
// legacy LEFORT_* variable was present. Split out for testing.
func promote(env []string, setenv func(string, string) error) (legacySeen bool) {
	for _, kv := range env {
		key, val, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(key, primary):
			suffix := strings.TrimPrefix(key, primary)
			if suffix == "" || strings.TrimSpace(val) == "" {
				continue
			}
			_ = setenv(legacy+suffix, val)
		case strings.HasPrefix(key, legacy):
			legacySeen = true
		}
	}
	return legacySeen
}
