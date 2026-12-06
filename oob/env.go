package oob

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// env returns the first non-empty value among the MARVIA_ and deprecated
// LEFORT_ spellings of key.
func env(key string) string {
	if v := strings.TrimSpace(os.Getenv("MARVIA_" + key)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("LEFORT_" + key))
}

func envInt(key string, def int64) int64 {
	n, err := strconv.ParseInt(env(key), 10, 64)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func envDuration(key string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(env(key))
	if err != nil || d <= 0 {
		return def
	}
	return d
}

// ConfigFromEnv builds the OOB configuration from the environment. The
// MARVIA_* names win over the deprecated LEFORT_* aliases.
//
//	MARVIA_OOB_BASE_URL       externally reachable callback root (required for OOB tests)
//	MARVIA_OOB_LISTEN         capture listener address (default ":8789")
//	MARVIA_OOB_API_TOKEN      token for the standalone retrieval API (optional)
//	MARVIA_OOB_MAX_BODY_BYTES captured body cap (default 1 MiB)
//	MARVIA_OOB_TOKEN_TTL      callback token lifetime (default 24h)
//	MARVIA_OOB_RETENTION      hit retention (default 168h)
//	MARVIA_OOB_RATE_LIMIT     hits per source IP per minute (default 120)
func ConfigFromEnv() Config {
	return Config{
		BaseURL:            env("OOB_BASE_URL"),
		ListenAddr:         defaultString(env("OOB_LISTEN"), ":8789"),
		APIToken:           env("OOB_API_TOKEN"),
		MaxBodyBytes:       envInt("OOB_MAX_BODY_BYTES", 1<<20),
		TokenTTL:           envDuration("OOB_TOKEN_TTL", 24*time.Hour),
		Retention:          envDuration("OOB_RETENTION", 7*24*time.Hour),
		RateLimitPerMinute: int(envInt("OOB_RATE_LIMIT", 120)),
	}
}

func defaultString(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
