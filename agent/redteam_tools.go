package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/auth"
	"github.com/Autumn-27/artex/browser"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/dedup"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/egress/uapool"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intel"
	"github.com/Autumn-27/artex/nuclei"
	"github.com/Autumn-27/artex/oob"
	"github.com/Autumn-27/artex/osint"
	"github.com/Autumn-27/artex/scan"
	"github.com/Autumn-27/artex/secrets"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/yamltpl"
)

// RedteamDeps is the host-injected wiring the red-team tools need. It is set
// once by the server after the manager is built; a nil dependency makes the
// corresponding tool report a clear capability-missing error rather than
// silently doing nothing.
type RedteamDeps struct {
	Config     config.Config
	ProxyAddr  func() string
	Traffic    *traffic.Traffic
	Evidence   *evidence.Store
	Screenshot browser.Screenshotter
	// OOB is the out-of-band callback server used by the JWT jku/x5u, gRPC and
	// deserialization checks. Nil makes those checks report a capability-missing
	// error instead of silently skipping.
	OOB oob.Server
	// LLM is the gateway used by the autonomous attack-path scorer.
	LLM func(ctx context.Context, system, prompt string) (string, error)
}

var defaultRedteam atomic.Pointer[RedteamDeps]

// SetDefaultRedteamDeps installs the process-wide dependency bundle.
func SetDefaultRedteamDeps(d *RedteamDeps) { defaultRedteam.Store(d) }

// SetRedteamDeps overrides the bundle for one ToolSet.
func (t *ToolSet) SetRedteamDeps(d *RedteamDeps) { t.redteam = d }

func (t *ToolSet) redteamDeps() *RedteamDeps {
	if t != nil && t.redteam != nil {
		return t.redteam
	}
	return defaultRedteam.Load()
}

// redteamHTTPClient builds an HTTP client that routes through the configured
// proxy/SOCKS5 endpoint and the egress governor, and applies the UA pool.
func redteamHTTPClient(d *RedteamDeps, namespace string) (*http.Client, error) {
	base := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	var rt http.RoundTripper
	socks5, tor, proxyDNS := d.Config.EgressProxyConfig()
	if socks5 != "" || tor {
		pc, err := egress.ProxyConfigFromSettings(socks5, tor, proxyDNS)
		if err != nil {
			return nil, err
		}
		rt, err = egress.NewSOCKS5Transport(context.Background(), base, pc, namespace)
		if err != nil {
			return nil, err
		}
	} else {
		if d.ProxyAddr != nil {
			if p := d.ProxyAddr(); p != "" {
				pu, err := url.Parse(p)
				if err == nil {
					base.Proxy = http.ProxyURL(pu)
				}
			}
		}
		rt = egress.Dynamic(namespace, base)
	}
	if d.Config.UAPool.Enabled {
		pool := uapool.New(uapool.EntriesFromStrings(d.Config.UAPool.Entries), uapool.ParseStrategy(d.Config.UAPool.Strategy), d.Config.UAPool.Sticky)
		rt = &uaRoundTripper{pool: pool, base: rt}
	}
	return &http.Client{Transport: rt, Timeout: 60 * time.Second}, nil
}

type uaRoundTripper struct {
	pool *uapool.Pool
	base http.RoundTripper
}

func (u *uaRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("User-Agent") == "" {
		req = req.Clone(req.Context())
		u.pool.Apply(req)
	}
	return u.base.RoundTrip(req)
}

func allowedPerm(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
	return acperm.Allowed()
}

// scanNuclei runs the native Nuclei scanner against explicit targets.
func (t *ToolSet) scanNuclei() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "scan_nuclei",
		Description: "Run the native Nuclei scanner against explicit targets. " +
			"The binary is located from nuclei.binary / ARTEX_NUCLEI_BINARY or PATH; if it is absent the call fails with a capability-missing error. " +
			"Target traffic goes through the recording/egress proxy and Nuclei's rate limit. Returns the parsed findings.",
		Schema: obj(map[string]any{
			"targets":      map[string]any{"type": "array", "items": str("URL or host")},
			"severity":     map[string]any{"type": "array", "items": str("critical|high|medium|low|info")},
			"template_dir": str("optional template directory"),
		}, "targets"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			d := t.redteamDeps()
			if d == nil {
				return actool.Errorf("scan_nuclei: red-team dependencies are not configured"), nil
			}
			var req struct {
				Targets     []string `json:"targets"`
				Severity    []string `json:"severity"`
				TemplateDir string   `json:"template_dir"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if len(req.Targets) == 0 {
				return actool.Errorf("targets is required"), nil
			}
			cfg := nuclei.Config{
				Binary:      d.Config.NucleiBinary(),
				TemplateDir: firstString(req.TemplateDir, d.Config.Nuclei.TemplateDir),
				Severities:  req.Severity,
				RateLimit:   d.Config.NucleiRateLimit(),
				Concurrency: d.Config.NucleiConcurrency(),
				Timeout:     d.Config.NucleiTimeout(),
			}
			if len(cfg.Severities) == 0 {
				cfg.Severities = d.Config.Nuclei.Severities
			}
			if d.ProxyAddr != nil {
				cfg.Proxy = d.ProxyAddr()
			}
			if d.Config.UAPool.Enabled {
				pool := uapool.New(uapool.EntriesFromStrings(d.Config.UAPool.Entries), uapool.ParseStrategy(d.Config.UAPool.Strategy), d.Config.UAPool.Sticky)
				cfg.UserAgent = pool.For("")
			}
			findings, err := nuclei.New(cfg).Run(ctx, req.Targets)
			if errors.Is(err, nuclei.ErrCapabilityMissing) {
				return actool.Errorf("capability missing: " + err.Error()), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			findings = dedupScanFindings(findings, dedupOptions(d.Config))
			return jsonResult(findings)
		},
	})
}

// scanYAML runs the dependency-free YAML template engine.
func (t *ToolSet) scanYAML() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "scan_yaml_templates",
		Description: "Run the built-in or configured YAML check templates against one target. " +
			"Requests go through the egress/proxy layer. Returns findings in the same shape as scan_nuclei.",
		Schema: obj(map[string]any{
			"target":       str("base URL or host"),
			"template_dir": str("optional directory of *.yaml templates; empty uses the built-ins"),
		}, "target"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			d := t.redteamDeps()
			if d == nil {
				return actool.Errorf("scan_yaml_templates: red-team dependencies are not configured"), nil
			}
			var req struct {
				Target      string `json:"target"`
				TemplateDir string `json:"template_dir"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(req.Target) == "" {
				return actool.Errorf("target is required"), nil
			}
			dir := firstString(req.TemplateDir, d.Config.YAMLTemplateDir())
			tpls, err := yamltpl.LoadDir(dir)
			if err != nil || len(tpls) == 0 {
				tpls, err = yamltpl.Builtins()
			}
			if err != nil {
				return actool.Errorf("load templates: " + err.Error()), nil
			}
			client, err := redteamHTTPClient(d, "yamltpl")
			if err != nil {
				return actool.Errorf("http client: " + err.Error()), nil
			}
			engine := &yamltpl.Engine{Doer: client, Resolver: netResolver{}, MaxBody: d.Config.YAML.MaxBodyBytes}
			var out []scan.Finding
			for _, tpl := range tpls {
				fs, err := engine.Execute(ctx, tpl, req.Target)
				if err != nil {
					continue
				}
				out = append(out, fs...)
			}
			out = dedupScanFindings(out, dedupOptions(d.Config))
			return jsonResult(out)
		},
	})
}

// osintLookup queries passive-recon providers and ingests the results.
func (t *ToolSet) osintLookup() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "osint_lookup",
		Description: "Query Shodan/Censys/Fofa for passive data about a domain, IP or CIDR and ingest it into the asset graph before any direct contact. " +
			"API keys come from the config or the credential store. Returns normalized observations.",
		Schema: obj(map[string]any{
			"domain": str("domain to query"),
			"ip":     str("IP address to query"),
			"cidr":   str("CIDR range to query"),
		}),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			d := t.redteamDeps()
			if d == nil {
				return actool.Errorf("osint_lookup: red-team dependencies are not configured"), nil
			}
			var req struct {
				Domain string `json:"domain"`
				IP     string `json:"ip"`
				CIDR   string `json:"cidr"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			cache, _ := intel.OpenCache(d.Config.OSINTCachePath())
			client := osint.New(osint.Config{
				ShodanKey: d.Config.OSINT.ShodanKey, CensysID: d.Config.OSINT.CensysID,
				CensysSecret: d.Config.OSINT.CensysSecret, FofaEmail: d.Config.OSINT.FofaEmail,
				FofaKey: d.Config.OSINT.FofaKey, Timeout: d.Config.OSINTTimeout(), Cache: cache,
				SecretLookup: secretFromStore,
			})
			res, err := client.Lookup(ctx, osint.Query{Domain: req.Domain, IP: req.IP, CIDR: req.CIDR})
			if errors.Is(err, osint.ErrQuotaExhausted) {
				return actool.Errorf("osint quota exhausted: " + err.Error()), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.as != nil {
				_ = osint.Ingest(t.as, res, t.taskID)
			}
			return jsonResult(res)
		},
	})
}

// scanSecrets scans captured responses for leaked credentials.
func (t *ToolSet) scanSecrets() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "scan_secrets",
		Description: "Scan captured HTTP responses, JS and HTML for leaked credentials. " +
			"Returns redacted previews only; the full value is written to the local evidence store.",
		Schema: obj(map[string]any{
			"max": intp("maximum matches to return (default 200)"),
		}),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			d := t.redteamDeps()
			if d == nil || d.Traffic == nil {
				return actool.Errorf("scan_secrets: traffic capture is not available"), nil
			}
			var req struct {
				Max int `json:"max"`
			}
			_ = json.Unmarshal(in, &req)
			if req.Max <= 0 {
				req.Max = 200
			}
			rules, err := secrets.LoadRules(d.Config.SecretsRulesPath())
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			sc := secrets.New(rules, d.Config.Secrets.Suppressions, d.Config.Secrets.MinEntropy)
			var out []secrets.Match
			_ = sc.ScanTraffic(ctx, d.Traffic, d.Evidence, d.Config.Secrets.MaxBodyBytes, func(m secrets.Match, _ string) {
				if len(out) < req.Max {
					out = append(out, m)
				}
			})
			return jsonResult(out)
		},
	})
}

// captureScreenshot captures and fingerprints one asset.
func (t *ToolSet) captureScreenshot() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "capture_screenshot",
		Description: "Capture a full-page screenshot of a web asset, store it in the evidence store, and return its perceptual hash. " +
			"Requires the shared browser to be available.",
		Schema: obj(map[string]any{
			"url":       str("asset URL"),
			"full_page": map[string]any{"type": "boolean", "description": "capture beyond the viewport"},
		}, "url"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			d := t.redteamDeps()
			if d == nil || d.Screenshot == nil {
				return actool.Errorf("capture_screenshot: browser screenshot capability is not available"), nil
			}
			var req struct {
				URL      string `json:"url"`
				FullPage bool   `json:"full_page"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(req.URL) == "" {
				return actool.Errorf("url is required"), nil
			}
			c := &browser.Capturer{Shot: d.Screenshot, Store: d.Evidence, Threshold: d.Config.Screenshot.HashDistance}
			res, err := c.Capture(ctx, req.URL, browser.Options{
				FullPage:       req.FullPage || d.Config.Screenshot.FullPage,
				ViewportWidth:  d.Config.Screenshot.ViewportWidth,
				ViewportHeight: d.Config.Screenshot.ViewportHeight,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		},
	})
}

// netResolver adapts net.DefaultResolver to yamltpl.Resolver.
type netResolver struct{}

func (netResolver) LookupCNAME(ctx context.Context, host string) ([]string, error) {
	c, err := net.DefaultResolver.LookupCNAME(ctx, host)
	if err != nil {
		return nil, err
	}
	return []string{strings.TrimSuffix(c, ".")}, nil
}

func (netResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

func secretFromStore(provider, field string) (string, bool) {
	cs := auth.Default()
	if cs == nil {
		return "", false
	}
	c, ok, err := cs.Get(provider, field)
	if err != nil || !ok {
		return "", false
	}
	return c.Password, true
}

func firstString(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func dedupOptions(cfg config.Config) dedup.Options {
	return dedup.Options{
		PathTemplate:        cfg.Dedup.PathTemplate,
		SimilarityThreshold: cfg.Dedup.SimilarityThreshold,
	}
}

// dedupScanFindings collapses duplicate scanner hits before they reach the
// agent, so a template that matches the same endpoint twice is reported once.
func dedupScanFindings(fs []scan.Finding, opts dedup.Options) []scan.Finding {
	if len(fs) < 2 {
		return fs
	}
	inputs := make([]dedup.Finding, len(fs))
	for i, f := range fs {
		path := ""
		if u, err := url.Parse(f.MatchedAt); err == nil {
			path = u.Path
		}
		inputs[i] = dedup.Finding{
			ID:         int64(i + 1),
			Host:       f.Host,
			Path:       path,
			VulnClass:  f.VulnClass(),
			Name:       f.Name,
			Summary:    f.Description,
			TemplateID: f.TemplateID,
			Severity:   f.ARTEXSeverity(),
		}
	}
	var out []scan.Finding
	for _, g := range dedup.Cluster(inputs, opts) {
		if g.Keep.ID > 0 && int(g.Keep.ID) <= len(fs) {
			out = append(out, fs[g.Keep.ID-1])
		}
	}
	return out
}
