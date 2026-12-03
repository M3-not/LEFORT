package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// EgressProfile controls the outbound request governor. The zero value keeps
// the historical lab behaviour (no pacing); StealthMode turns the governor on
// and applies the rate, burst, UA rotation and jitter below.
type EgressProfile struct {
	RequestsPerSecond float64       `json:"requests_per_second,omitempty"`
	BurstSize         int           `json:"burst_size,omitempty"`
	UARotation        bool          `json:"ua_rotation,omitempty"`
	NoiseJitter       time.Duration `json:"noise_jitter,omitempty"`
	StealthMode       bool          `json:"stealth_mode,omitempty"`
	// Profile names a built-in profile (quiet, balanced, aggressive). When set
	// it supplies the rate/burst/concurrency defaults and the fields above
	// override them.
	Profile string `json:"profile,omitempty"`
	// SOCKS5 routes target traffic through a SOCKS5 endpoint ("socks5://host:port").
	// Tor is shorthand for the local Tor SOCKS port (127.0.0.1:9050). When either
	// is set the endpoint is bootstrapped once and a failure is fatal: traffic
	// never falls back to a direct connection.
	SOCKS5 string `json:"socks5,omitempty"`
	Tor    bool   `json:"tor,omitempty"`
	// ProxyDNS resolves target hostnames through the SOCKS5 endpoint (the
	// default when SOCKS5/Tor is set) instead of locally, so DNS does not leak.
	ProxyDNS bool `json:"proxy_dns,omitempty"`
}

// AuthConfig configures the credential store, password spray policy, and hash
// cracking socket. BoltPath defaults to data/auth/credentials.db.
type AuthConfig struct {
	BoltPath     string `json:"bolt_path,omitempty"`
	HashcatAddr  string `json:"hashcat_addr,omitempty"`
	MaxSpray     int    `json:"max_spray_attempts,omitempty"`
	SprayWindowS int    `json:"spray_window_seconds,omitempty"`
}

// PostexConfig configures the post-exploitation clients.
type PostexConfig struct {
	SliverAddr  string `json:"sliver_addr,omitempty"`
	SliverToken string `json:"sliver_token,omitempty"`
	LightAgent  string `json:"light_agent_addr,omitempty"`
	CertFile    string `json:"light_agent_cert,omitempty"`
	KeyFile     string `json:"light_agent_key,omitempty"`
}

// CloudConfig configures the cloud asset enumerators. Credentials come from the
// credential store first, then the provider's standard environment variables.
type CloudConfig struct {
	AWSRegion   string `json:"aws_region,omitempty"`
	AzureTenant string `json:"azure_tenant,omitempty"`
	AzureClient string `json:"azure_client,omitempty"`
	AzureSecret string `json:"azure_secret,omitempty"`
	AzureSub    string `json:"azure_subscription,omitempty"`
	GCPProject  string `json:"gcp_project,omitempty"`
	GCPToken    string `json:"gcp_token,omitempty"`
}

// EnrichConfig toggles the additional enrichers. All default on.
type EnrichConfig struct {
	SubdomainTakeover bool `json:"subdomain_takeover"`
	CertTransparency  bool `json:"cert_transparency"`
	ASNPivot          bool `json:"asn_pivot"`
	// Subdomain brute-force settings.
	WordlistPath string   `json:"wordlist_path,omitempty"`
	MaxWords     int      `json:"max_words,omitempty"`
	Resolvers    []string `json:"resolvers,omitempty"`
	Concurrency  int      `json:"concurrency,omitempty"`
}

// EnrichConfigured reports whether the enrich block set any of the three
// additional enricher toggles. An absent block (all false) keeps them on.
func (c Config) EnrichConfigured() bool {
	return c.Enrich.SubdomainTakeover || c.Enrich.CertTransparency || c.Enrich.ASNPivot
}

// SynthesizeConfig configures Nuclei template generation.
type SynthesizeConfig struct {
	Enabled bool   `json:"enabled"`
	Model   string `json:"model,omitempty"`
}

// ChainConfig configures attack-path analysis.
type ChainConfig struct {
	Enabled bool `json:"enabled"`
	// Decay multiplies the CVSS score at each hop; 0 uses the 0.85 default.
	Decay float64 `json:"decay,omitempty"`
}

// GraphQLConfig configures the GraphQL auditor.
type GraphQLConfig struct {
	Enabled  bool `json:"enabled"`
	MaxDepth int  `json:"max_depth,omitempty"`
}

// WSConfig configures the WebSocket fuzzer.
type WSConfig struct {
	Enabled bool `json:"enabled"`
}

// CoordConfig configures the coordinated multi-agent pool.
type CoordConfig struct {
	Enabled bool `json:"enabled"`
	Workers int  `json:"workers,omitempty"`
}

// MemoryConfig configures the BoltDB target memory.
type MemoryConfig struct {
	BoltPath  string `json:"bolt_path,omitempty"`
	PruneDays int    `json:"prune_days,omitempty"`
}

func envBool(name string) (bool, bool) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return false, false
	}
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes"), true
}

// AuthBoltPath resolves the credential store file: LEFORT_AUTH_BOLT, then the
// config value, then data/auth/credentials.db under the base dir.
func (c Config) AuthBoltPath() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_AUTH_BOLT")); v != "" {
		return v
	}
	if p := strings.TrimSpace(c.Auth.BoltPath); p != "" {
		return p
	}
	return filepath.Join(BaseDir(), "data", "auth", "credentials.db")
}

// MemoryBoltPath resolves the target-memory file: LEFORT_MEMORY_BOLT, then the
// config value, then data/memory/sessions.db under the base dir.
func (c Config) MemoryBoltPath() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_MEMORY_BOLT")); v != "" {
		return v
	}
	if p := strings.TrimSpace(c.Memory.BoltPath); p != "" {
		return p
	}
	return filepath.Join(BaseDir(), "data", "memory", "sessions.db")
}

// MemoryPruneDays resolves the retention window (default 90 days).
func (c Config) MemoryPruneDays() int {
	if v := strings.TrimSpace(os.Getenv("LEFORT_MEMORY_PRUNE_DAYS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	if c.Memory.PruneDays > 0 {
		return c.Memory.PruneDays
	}
	return 90
}

// CoordEnabled reports whether coordinated multi-agent execution is on,
// preferring LEFORT_COORD_ENABLED.
func (c Config) CoordEnabled() bool {
	if v, ok := envBool("LEFORT_COORD_ENABLED"); ok {
		return v
	}
	return c.Coord.Enabled
}

// CoordWorkers returns the pool size, defaulting to 4.
func (c Config) CoordWorkers() int {
	if v := strings.TrimSpace(os.Getenv("LEFORT_COORD_WORKERS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	if c.Coord.Workers > 0 {
		return c.Coord.Workers
	}
	return 4
}

// EgressStealth reports whether the stealth governor is on, preferring
// LEFORT_EGRESS_STEALTH.
func (c Config) EgressStealth() bool {
	if v, ok := envBool("LEFORT_EGRESS_STEALTH"); ok {
		return v
	}
	return c.Egress.StealthMode
}
