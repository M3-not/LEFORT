package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// validateRedteam checks the optional red-team blocks. Every field is additive,
// so an absent block (zero value) is always valid; only an explicitly invalid
// value is rejected.
func (c Config) validateRedteam() error {
	if c.Nuclei.RateLimit < 0 || c.Nuclei.Concurrency < 0 || c.Nuclei.TimeoutSecs < 0 {
		return fmt.Errorf("nuclei: rate_limit, concurrency and timeout_seconds must not be negative")
	}
	for _, s := range c.Nuclei.Severities {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "critical", "high", "medium", "low", "info", "unknown":
		default:
			return fmt.Errorf("nuclei: invalid severity %q", s)
		}
	}
	if t := c.Dedup.SimilarityThreshold; t < 0 || t > 1 {
		return fmt.Errorf("dedup: similarity_threshold must be between 0 and 1")
	}
	if c.Screenshot.ViewportWidth < 0 || c.Screenshot.ViewportHeight < 0 || c.Screenshot.HashDistance < 0 {
		return fmt.Errorf("screenshot: viewport and hash_distance must not be negative")
	}
	switch strings.ToLower(strings.TrimSpace(c.UAPool.Strategy)) {
	case "", "per_request", "per-host-request", "per_host_session", "per-host-session", "weighted", "host", "sticky":
	default:
		return fmt.Errorf("ua_pool: unknown strategy %q", c.UAPool.Strategy)
	}
	if c.OSINT.TimeoutSecs < 0 || c.OSINT.CacheMaxAgeHr < 0 {
		return fmt.Errorf("osint: timeout_seconds and cache_max_age_hours must not be negative")
	}
	if c.Secrets.MinEntropy < 0 {
		return fmt.Errorf("secrets: min_entropy must not be negative")
	}
	return nil
}

// NucleiConfig configures the native Nuclei runner. An empty Binary means the
// runner looks for "nuclei" in PATH and, when it is absent, reports a clear
// capability-missing error instead of silently skipping the scan.
type NucleiConfig struct {
	Binary      string   `json:"binary,omitempty"`
	TemplateDir string   `json:"template_dir,omitempty"`
	Severities  []string `json:"severities,omitempty"`
	RateLimit   int      `json:"rate_limit,omitempty"`
	Concurrency int      `json:"concurrency,omitempty"`
	TimeoutSecs int      `json:"timeout_seconds,omitempty"`
	ExtraArgs   []string `json:"extra_args,omitempty"`
}

// YAMLConfig configures the dependency-free YAML template engine.
type YAMLConfig struct {
	Enabled      bool   `json:"enabled"`
	TemplateDir  string `json:"template_dir,omitempty"`
	MaxBodyBytes int64  `json:"max_body_bytes,omitempty"`
}

// OSINTConfig configures passive-recon providers. Keys may also be supplied by
// the credential store; anything set here is a secret and must not be logged.
type OSINTConfig struct {
	Enabled       bool   `json:"enabled"`
	ShodanKey     string `json:"shodan_key,omitempty"`
	CensysID      string `json:"censys_id,omitempty"`
	CensysSecret  string `json:"censys_secret,omitempty"`
	FofaEmail     string `json:"fofa_email,omitempty"`
	FofaKey       string `json:"fofa_key,omitempty"`
	CachePath     string `json:"cache_path,omitempty"`
	TimeoutSecs   int    `json:"timeout_seconds,omitempty"`
	CacheMaxAgeHr int    `json:"cache_max_age_hours,omitempty"`
}

// SecretsConfig configures the credential scanner.
type SecretsConfig struct {
	Enabled      bool     `json:"enabled"`
	RulesPath    string   `json:"rules_path,omitempty"`
	Suppressions []string `json:"suppressions,omitempty"`
	MinEntropy   float64  `json:"min_entropy,omitempty"`
	MaxBodyBytes int64    `json:"max_body_bytes,omitempty"`
}

// DedupConfig configures the finding deduplication engine.
type DedupConfig struct {
	Enabled             bool    `json:"enabled"`
	PathTemplate        bool    `json:"path_template,omitempty"`
	SimilarityThreshold float64 `json:"similarity_threshold,omitempty"`
}

// ScreenshotConfig configures screenshot capture and visual fingerprinting.
type ScreenshotConfig struct {
	Enabled        bool   `json:"enabled"`
	FullPage       bool   `json:"full_page,omitempty"`
	ViewportWidth  int    `json:"viewport_width,omitempty"`
	ViewportHeight int    `json:"viewport_height,omitempty"`
	HashDistance   int    `json:"hash_distance,omitempty"`
	Dir            string `json:"dir,omitempty"`
}

// UAPoolConfig configures the standalone user-agent rotation pool.
type UAPoolConfig struct {
	Enabled  bool     `json:"enabled"`
	Strategy string   `json:"strategy,omitempty"` // per_request | per_host_session | weighted
	Sticky   bool     `json:"sticky,omitempty"`
	Entries  []string `json:"entries,omitempty"`
}

func envInt(name string) (int, bool) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, false
	}
	return n, true
}

// NucleiBinary resolves the Nuclei binary: ARTEX_NUCLEI_BINARY, then the config
// value, then "nuclei" (looked up in PATH by the runner).
func (c Config) NucleiBinary() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_NUCLEI_BINARY")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.Nuclei.Binary); v != "" {
		return v
	}
	return "nuclei"
}

// NucleiRateLimit resolves the scanner rate: ARTEX_NUCLEI_RATE, config, 50.
func (c Config) NucleiRateLimit() int {
	if n, ok := envInt("ARTEX_NUCLEI_RATE"); ok && n > 0 {
		return n
	}
	if c.Nuclei.RateLimit > 0 {
		return c.Nuclei.RateLimit
	}
	return 50
}

// NucleiConcurrency resolves the scanner concurrency: ARTEX_NUCLEI_CONCURRENCY,
// config, 25.
func (c Config) NucleiConcurrency() int {
	if n, ok := envInt("ARTEX_NUCLEI_CONCURRENCY"); ok && n > 0 {
		return n
	}
	if c.Nuclei.Concurrency > 0 {
		return c.Nuclei.Concurrency
	}
	return 25
}

// NucleiTimeout resolves the scanner deadline: ARTEX_NUCLEI_TIMEOUT_SECONDS,
// config, 15 minutes.
func (c Config) NucleiTimeout() time.Duration {
	if n, ok := envInt("ARTEX_NUCLEI_TIMEOUT_SECONDS"); ok && n > 0 {
		return time.Duration(n) * time.Second
	}
	if c.Nuclei.TimeoutSecs > 0 {
		return time.Duration(c.Nuclei.TimeoutSecs) * time.Second
	}
	return 15 * time.Minute
}

// YAMLTemplateDir resolves the YAML template directory: ARTEX_YAML_TEMPLATES,
// config, data/yamltpl under the base dir.
func (c Config) YAMLTemplateDir() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_YAML_TEMPLATES")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.YAML.TemplateDir); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "yamltpl")
}

// OSINTCachePath resolves the OSINT cache: ARTEX_OSINT_CACHE, config,
// data/osint/cache.sqlite.
func (c Config) OSINTCachePath() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_OSINT_CACHE")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.OSINT.CachePath); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "osint", "cache.sqlite")
}

// OSINTTimeout resolves the provider request timeout (default 30s).
func (c Config) OSINTTimeout() time.Duration {
	if n, ok := envInt("ARTEX_OSINT_TIMEOUT_SECONDS"); ok && n > 0 {
		return time.Duration(n) * time.Second
	}
	if c.OSINT.TimeoutSecs > 0 {
		return time.Duration(c.OSINT.TimeoutSecs) * time.Second
	}
	return 30 * time.Second
}

// SecretsRulesPath resolves the secrets rules file: ARTEX_SECRETS_RULES, config,
// data/secrets/rules.yaml.
func (c Config) SecretsRulesPath() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SECRETS_RULES")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.Secrets.RulesPath); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "secrets", "rules.yaml")
}

// ScreenshotDir resolves the screenshot artifact directory: ARTEX_SCREENSHOT_DIR,
// config, data/screenshots.
func (c Config) ScreenshotDir() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SCREENSHOT_DIR")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.Screenshot.Dir); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "screenshots")
}

// EgressProxyConfig returns the SOCKS5/Tor settings as a plain struct so the
// egress package does not need to import config.
func (c Config) EgressProxyConfig() (socks5 string, tor, proxyDNS bool) {
	socks5 = strings.TrimSpace(c.Egress.SOCKS5)
	tor = c.Egress.Tor
	proxyDNS = c.Egress.ProxyDNS || socks5 != "" || tor
	return
}

// EnrichWordlistPath resolves the subdomain wordlist: ARTEX_SUBDOMAIN_WORDLIST,
// config, data/wordlists/subdomains.txt.
func (c Config) EnrichWordlistPath() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SUBDOMAIN_WORDLIST")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.Enrich.WordlistPath); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "wordlists", "subdomains.txt")
}

// EnrichMaxWords caps how many wordlist entries one brute-force run uses
// (default 5000).
func (c Config) EnrichMaxWords() int {
	if n, ok := envInt("ARTEX_SUBDOMAIN_MAX_WORDS"); ok && n > 0 {
		return n
	}
	if c.Enrich.MaxWords > 0 {
		return c.Enrich.MaxWords
	}
	return 5000
}

// EnrichConcurrency resolves the brute-force concurrency (default 20).
func (c Config) EnrichConcurrency() int {
	if n, ok := envInt("ARTEX_SUBDOMAIN_CONCURRENCY"); ok && n > 0 {
		return n
	}
	if c.Enrich.Concurrency > 0 {
		return c.Enrich.Concurrency
	}
	return 20
}
