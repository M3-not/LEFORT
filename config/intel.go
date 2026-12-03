package config

import (
	"os"
	"path/filepath"
	"strings"
)

// Intel configures the intelligence layer: NVD lookups, the local NVD cache,
// and the cross-run engagement memory. Every field is optional; the defaults
// keep both databases under data/intel next to the executable.
//
// The block is additive. A config file without it loads exactly as before, so
// existing deployments need no change.
type Intel struct {
	// NVDAPIKey raises NVD's rate limit from 5 to 50 requests per 30 seconds.
	// It is optional; without it lookups still work, just more slowly.
	NVDAPIKey string `json:"nvd_api_key,omitempty"`
	// Offline disables all NVD network access. Cached answers are still used,
	// and findings without a cached answer are scored by the local heuristic.
	Offline bool `json:"offline,omitempty"`
	// CachePath is the SQLite file for cached NVD responses.
	CachePath string `json:"cache_path,omitempty"`
	// MemoryPath is the SQLite file for cross-run engagement memory.
	MemoryPath string `json:"memory_path,omitempty"`
}

// IntelAPIKey returns the NVD API key, preferring LEFORT_NVD_API_KEY.
func (c Config) IntelAPIKey() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_NVD_API_KEY")); v != "" {
		return v
	}
	return strings.TrimSpace(c.Intel.NVDAPIKey)
}

// IntelOffline reports whether NVD access is disabled, preferring
// LEFORT_INTEL_OFFLINE.
func (c Config) IntelOffline() bool {
	if v := strings.TrimSpace(os.Getenv("LEFORT_INTEL_OFFLINE")); v != "" {
		return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
	}
	return c.Intel.Offline
}

// IntelCachePath resolves the NVD cache file: LEFORT_INTEL_CACHE, then the
// config value, then data/intel/nvd-cache.sqlite under the base dir.
func (c Config) IntelCachePath() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_INTEL_CACHE")); v != "" {
		return v
	}
	if p := strings.TrimSpace(c.Intel.CachePath); p != "" {
		return p
	}
	return filepath.Join(BaseDir(), "data", "intel", "nvd-cache.sqlite")
}

// IntelMemoryPath resolves the engagement memory file: LEFORT_INTEL_MEMORY,
// then the config value, then data/intel/engagement-memory.sqlite.
func (c Config) IntelMemoryPath() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_INTEL_MEMORY")); v != "" {
		return v
	}
	if p := strings.TrimSpace(c.Intel.MemoryPath); p != "" {
		return p
	}
	return filepath.Join(BaseDir(), "data", "intel", "engagement-memory.sqlite")
}
