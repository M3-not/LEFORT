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
	if err := c.validateExpansion(); err != nil {
		return err
	}
	return nil
}

// EvasionConfig configures WAF/IDS fingerprinting and adaptive evasion.
type EvasionConfig struct {
	Enabled      bool   `json:"enabled"`
	StrategyFile string `json:"strategy_file,omitempty"`
}

// TimingConfig configures the standalone request-timing engine.
type TimingConfig struct {
	Enabled      bool     `json:"enabled"`
	Distribution string   `json:"distribution,omitempty"` // uniform | gaussian | exponential
	MinMillis    int      `json:"min_millis,omitempty"`
	MaxMillis    int      `json:"max_millis,omitempty"`
	PerHostRPS   float64  `json:"per_host_rps,omitempty"`
	Burst        int      `json:"burst,omitempty"`
	LowAndSlow   bool     `json:"low_and_slow,omitempty"`
	WindowHours  int      `json:"window_hours,omitempty"`
	BatchSize    int      `json:"batch_size,omitempty"`
	DecoyRate    float64  `json:"decoy_rate,omitempty"`
	DecoyPaths   []string `json:"decoy_paths,omitempty"`
}

// OAuthConfig configures the OAuth/OIDC analyzer.
type OAuthConfig struct {
	Enabled bool `json:"enabled"`
}

// JWTConfig configures the JWT attack suite.
type JWTConfig struct {
	Enabled        bool   `json:"enabled"`
	WordlistPath   string `json:"wordlist_path,omitempty"`
	MaxSecretTries int    `json:"max_secret_tries,omitempty"`
}

// SAMLConfig configures the SAML analyzer.
type SAMLConfig struct {
	Enabled bool `json:"enabled"`
}

// ProxyConfig configures the HTTP/2 and HTTP/3 extensions.
type ProxyConfig struct {
	H2  bool `json:"h2"`
	H2C bool `json:"h2c"`
	H3  bool `json:"h3"`
}

// ProtoConfig configures the gRPC/Protobuf fuzzer.
type ProtoConfig struct {
	Enabled     bool `json:"enabled"`
	MaxDepth    int  `json:"max_depth,omitempty"`
	MaxRepeated int  `json:"max_repeated,omitempty"`
}

// RaceConfig configures the race-condition detector.
type RaceConfig struct {
	Enabled     bool `json:"enabled"`
	Concurrency int  `json:"concurrency,omitempty"`
}

// LogicConfig configures the business-logic analyzer.
type LogicConfig struct {
	Enabled bool `json:"enabled"`
}

// CloudMetaConfig configures the IMDS prober.
type CloudMetaConfig struct {
	Enabled bool `json:"enabled"`
}

// K8sConfig configures the Kubernetes scanner.
type K8sConfig struct {
	Enabled bool  `json:"enabled"`
	Ports   []int `json:"ports,omitempty"`
}

// PlannerConfig configures the autonomous attack-path scorer.
type PlannerConfig struct {
	Enabled             bool    `json:"enabled"`
	MaxLLMCallsPerRound int     `json:"max_llm_calls_per_round,omitempty"`
	MinConfidence       float64 `json:"min_confidence,omitempty"`
	Manual              bool    `json:"manual,omitempty"`
}

// FuzzConfig configures prototype pollution and mass assignment.
type FuzzConfig struct {
	Enabled bool `json:"enabled"`
}

// DeserConfig configures the deserialization gadget detector.
type DeserConfig struct {
	Enabled     bool   `json:"enabled"`
	CallbackURL string `json:"callback_url,omitempty"`
}

func (c Config) validateExpansion() error {
	switch strings.ToLower(strings.TrimSpace(c.Timing.Distribution)) {
	case "", "uniform", "gaussian", "exponential":
	default:
		return fmt.Errorf("timing: unknown distribution %q", c.Timing.Distribution)
	}
	if c.Timing.MinMillis < 0 || c.Timing.MaxMillis < 0 || c.Timing.PerHostRPS < 0 || c.Timing.Burst < 0 || c.Timing.WindowHours < 0 || c.Timing.BatchSize < 0 {
		return fmt.Errorf("timing: numeric fields must not be negative")
	}
	if c.Timing.MaxMillis > 0 && c.Timing.MinMillis > c.Timing.MaxMillis {
		return fmt.Errorf("timing: min_millis must not exceed max_millis")
	}
	if c.Timing.DecoyRate < 0 || c.Timing.DecoyRate > 1 {
		return fmt.Errorf("timing: decoy_rate must be between 0 and 1")
	}
	if c.Race.Concurrency < 0 || c.Race.Concurrency > 50 {
		return fmt.Errorf("race: concurrency must be between 0 and 50")
	}
	if c.Proto.MaxDepth < 0 || c.Proto.MaxRepeated < 0 {
		return fmt.Errorf("proto: max_depth and max_repeated must not be negative")
	}
	if c.Planner.MinConfidence < 0 || c.Planner.MinConfidence > 1 {
		return fmt.Errorf("planner: min_confidence must be between 0 and 1")
	}
	if c.Planner.MaxLLMCallsPerRound < 0 {
		return fmt.Errorf("planner: max_llm_calls_per_round must not be negative")
	}
	if c.JWT.MaxSecretTries < 0 {
		return fmt.Errorf("jwt: max_secret_tries must not be negative")
	}
	return nil
}

// EvasionStrategyFile resolves the evasion strategy YAML path.
func (c Config) EvasionStrategyFile() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_EVASION_STRATEGIES")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.Evasion.StrategyFile); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "evasion", "strategies.yaml")
}

// JWTWordlistPath resolves the JWT weak-secret wordlist.
func (c Config) JWTWordlistPath() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_JWT_WORDLIST")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.JWT.WordlistPath); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "wordlists", "jwt-secrets.txt")
}

// TimingWindow resolves the low-and-slow window (default 2h).
func (c Config) TimingWindow() time.Duration {
	if c.Timing.WindowHours > 0 {
		return time.Duration(c.Timing.WindowHours) * time.Hour
	}
	return 2 * time.Hour
}

// TimingDistribution resolves the jitter distribution (default uniform).
func (c Config) TimingDistribution() string {
	if v := strings.ToLower(strings.TrimSpace(c.Timing.Distribution)); v != "" {
		return v
	}
	return "uniform"
}

// TimingMin resolves the minimum jitter (default 100ms).
func (c Config) TimingMin() time.Duration {
	if c.Timing.MinMillis > 0 {
		return time.Duration(c.Timing.MinMillis) * time.Millisecond
	}
	return 100 * time.Millisecond
}

// TimingMax resolves the maximum jitter (default 2s).
func (c Config) TimingMax() time.Duration {
	if c.Timing.MaxMillis > 0 {
		return time.Duration(c.Timing.MaxMillis) * time.Millisecond
	}
	return 2 * time.Second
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

// NucleiBinary resolves the Nuclei binary: LEFORT_NUCLEI_BINARY, then the config
// value, then "nuclei" (looked up in PATH by the runner).
func (c Config) NucleiBinary() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_NUCLEI_BINARY")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.Nuclei.Binary); v != "" {
		return v
	}
	return "nuclei"
}

// NucleiRateLimit resolves the scanner rate: LEFORT_NUCLEI_RATE, config, 50.
func (c Config) NucleiRateLimit() int {
	if n, ok := envInt("LEFORT_NUCLEI_RATE"); ok && n > 0 {
		return n
	}
	if c.Nuclei.RateLimit > 0 {
		return c.Nuclei.RateLimit
	}
	return 50
}

// NucleiConcurrency resolves the scanner concurrency: LEFORT_NUCLEI_CONCURRENCY,
// config, 25.
func (c Config) NucleiConcurrency() int {
	if n, ok := envInt("LEFORT_NUCLEI_CONCURRENCY"); ok && n > 0 {
		return n
	}
	if c.Nuclei.Concurrency > 0 {
		return c.Nuclei.Concurrency
	}
	return 25
}

// NucleiTimeout resolves the scanner deadline: LEFORT_NUCLEI_TIMEOUT_SECONDS,
// config, 15 minutes.
func (c Config) NucleiTimeout() time.Duration {
	if n, ok := envInt("LEFORT_NUCLEI_TIMEOUT_SECONDS"); ok && n > 0 {
		return time.Duration(n) * time.Second
	}
	if c.Nuclei.TimeoutSecs > 0 {
		return time.Duration(c.Nuclei.TimeoutSecs) * time.Second
	}
	return 15 * time.Minute
}

// YAMLTemplateDir resolves the YAML template directory: LEFORT_YAML_TEMPLATES,
// config, data/yamltpl under the base dir.
func (c Config) YAMLTemplateDir() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_YAML_TEMPLATES")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.YAML.TemplateDir); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "yamltpl")
}

// OSINTCachePath resolves the OSINT cache: LEFORT_OSINT_CACHE, config,
// data/osint/cache.sqlite.
func (c Config) OSINTCachePath() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_OSINT_CACHE")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.OSINT.CachePath); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "osint", "cache.sqlite")
}

// OSINTTimeout resolves the provider request timeout (default 30s).
func (c Config) OSINTTimeout() time.Duration {
	if n, ok := envInt("LEFORT_OSINT_TIMEOUT_SECONDS"); ok && n > 0 {
		return time.Duration(n) * time.Second
	}
	if c.OSINT.TimeoutSecs > 0 {
		return time.Duration(c.OSINT.TimeoutSecs) * time.Second
	}
	return 30 * time.Second
}

// SecretsRulesPath resolves the secrets rules file: LEFORT_SECRETS_RULES, config,
// data/secrets/rules.yaml.
func (c Config) SecretsRulesPath() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_SECRETS_RULES")); v != "" {
		return v
	}
	if v := strings.TrimSpace(c.Secrets.RulesPath); v != "" {
		return v
	}
	return filepath.Join(BaseDir(), "data", "secrets", "rules.yaml")
}

// ScreenshotDir resolves the screenshot artifact directory: LEFORT_SCREENSHOT_DIR,
// config, data/screenshots.
func (c Config) ScreenshotDir() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_SCREENSHOT_DIR")); v != "" {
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

// EnrichWordlistPath resolves the subdomain wordlist: LEFORT_SUBDOMAIN_WORDLIST,
// config, data/wordlists/subdomains.txt.
func (c Config) EnrichWordlistPath() string {
	if v := strings.TrimSpace(os.Getenv("LEFORT_SUBDOMAIN_WORDLIST")); v != "" {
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
	if n, ok := envInt("LEFORT_SUBDOMAIN_MAX_WORDS"); ok && n > 0 {
		return n
	}
	if c.Enrich.MaxWords > 0 {
		return c.Enrich.MaxWords
	}
	return 5000
}

// EnrichConcurrency resolves the brute-force concurrency (default 20).
func (c Config) EnrichConcurrency() int {
	if n, ok := envInt("LEFORT_SUBDOMAIN_CONCURRENCY"); ok && n > 0 {
		return n
	}
	if c.Enrich.Concurrency > 0 {
		return c.Enrich.Concurrency
	}
	return 20
}
