// Package osint queries passive-recon providers (Shodan, Censys, Fofa) and
// normalizes their answers into the asset graph before ARTEX makes any direct
// contact with a target. Every request goes through the egress governor, and a
// provider that reports quota exhaustion yields a clear, typed error.
package osint

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intel"
)

// ErrQuotaExhausted is returned when a provider rejects a request for quota or
// rate reasons after the retry budget is spent.
var ErrQuotaExhausted = errors.New("osint: provider quota exhausted")

// Query is one passive lookup. Exactly one field is normally set.
type Query struct {
	Domain string `json:"domain,omitempty"`
	IP     string `json:"ip,omitempty"`
	CIDR   string `json:"cidr,omitempty"`
}

func (q Query) String() string {
	switch {
	case q.Domain != "":
		return "domain:" + q.Domain
	case q.IP != "":
		return "ip:" + q.IP
	case q.CIDR != "":
		return "cidr:" + q.CIDR
	}
	return ""
}

// Result is one normalized passive observation.
type Result struct {
	Provider  string         `json:"provider"`
	IP        string         `json:"ip,omitempty"`
	Port      int            `json:"port,omitempty"`
	Service   string         `json:"service,omitempty"`
	Banner    string         `json:"banner,omitempty"`
	Cert      string         `json:"cert,omitempty"`
	Hostnames []string       `json:"hostnames,omitempty"`
	LastSeen  string         `json:"last_seen,omitempty"`
	Raw       map[string]any `json:"raw,omitempty"`
}

// SecretLookup resolves a provider secret from the credential store. It is
// consulted before the config values, so keys need not live in the config file.
type SecretLookup func(provider, field string) (string, bool)

// Config configures the client. Keys may be empty; a provider without a key is
// simply skipped.
type Config struct {
	ShodanKey    string
	CensysID     string
	CensysSecret string
	FofaEmail    string
	FofaKey      string
	Timeout      time.Duration
	Cache        *intel.Cache
	CacheMaxAge  time.Duration
	SecretLookup SecretLookup
	HTTP         *http.Client
}

// Client queries the configured providers.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a client. Its HTTP client is governed by the egress layer.
func New(cfg Config) *Client {
	if cfg.HTTP == nil {
		tr := &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 15 * time.Second,
		}
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		cfg.HTTP = &http.Client{Transport: egress.Dynamic("osint", tr), Timeout: timeout}
	}
	if cfg.CacheMaxAge <= 0 {
		cfg.CacheMaxAge = 24 * time.Hour
	}
	return &Client{cfg: cfg, http: cfg.HTTP}
}

func (c *Client) secret(provider, field, fallback string) string {
	if c.cfg.SecretLookup != nil {
		if v, ok := c.cfg.SecretLookup(provider, field); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return fallback
}

// Lookup queries every configured provider and returns the merged results. A
// provider failure is returned alongside the results the others produced; when
// every provider failed for quota reasons the error wraps ErrQuotaExhausted.
func (c *Client) Lookup(ctx context.Context, q Query) ([]Result, error) {
	if q.String() == "" {
		return nil, fmt.Errorf("osint: empty query")
	}
	var (
		out     []Result
		errs    []error
		quota   int
		queried int
	)
	providers := []struct {
		name string
		fn   func(context.Context, Query) ([]Result, error)
		key  string
	}{
		{"shodan", c.shodan, c.secret("shodan", "api_key", c.cfg.ShodanKey)},
		{"censys", c.censys, c.secret("censys", "api_secret", c.cfg.CensysSecret)},
		{"fofa", c.fofa, c.secret("fofa", "api_key", c.cfg.FofaKey)},
	}
	for _, p := range providers {
		if strings.TrimSpace(p.key) == "" {
			continue
		}
		queried++
		res, err := p.fn(ctx, q)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.name, err))
			if errors.Is(err, ErrQuotaExhausted) {
				quota++
			}
			continue
		}
		out = append(out, res...)
	}
	if queried == 0 {
		return nil, fmt.Errorf("osint: no provider configured (set a Shodan/Censys/Fofa key)")
	}
	if len(out) == 0 && len(errs) > 0 {
		if quota == len(errs) {
			return nil, fmt.Errorf("%w: %v", ErrQuotaExhausted, errors.Join(errs...))
		}
		return nil, errors.Join(errs...)
	}
	return out, nil
}

func (c *Client) getJSON(ctx context.Context, rawURL string, headers map[string]string, out any) error {
	return c.doJSON(ctx, http.MethodGet, rawURL, headers, nil, out)
}

func (c *Client) doJSON(ctx context.Context, method, rawURL string, headers map[string]string, body io.Reader, out any) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
		if err != nil {
			return err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("User-Agent", "ARTEX-osint/1.0")
		resp, err := c.http.Do(req)
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusOK {
			data, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			resp.Body.Close()
			if rerr != nil {
				return rerr
			}
			return json.Unmarshal(data, out)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Errorf("%w: HTTP %d", ErrQuotaExhausted, resp.StatusCode)
		case http.StatusTooManyRequests:
			lastErr = fmt.Errorf("%w: HTTP 429", ErrQuotaExhausted)
			if d := retryAfter(resp.Header.Get("Retry-After")); d > 0 {
				select {
				case <-time.After(d):
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			continue
		default:
			return fmt.Errorf("osint: HTTP %d", resp.StatusCode)
		}
	}
	if lastErr == nil {
		lastErr = ErrQuotaExhausted
	}
	return lastErr
}

func retryAfter(v string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return 0
	}
	if n > 5 {
		n = 5
	}
	return time.Duration(n) * time.Second
}

func (c *Client) cached(ctx context.Context, key string) ([]Result, bool) {
	if c.cfg.Cache == nil {
		return nil, false
	}
	body, _, ok, err := c.cfg.Cache.Get(ctx, "osint:"+key, c.cfg.CacheMaxAge)
	if err != nil || !ok {
		return nil, false
	}
	var res []Result
	if json.Unmarshal(body, &res) != nil {
		return nil, false
	}
	return res, true
}

func (c *Client) store(ctx context.Context, key string, res []Result) {
	if c.cfg.Cache == nil {
		return
	}
	body, err := json.Marshal(res)
	if err != nil {
		return
	}
	_ = c.cfg.Cache.Put(ctx, "osint:"+key, body)
}

func (c *Client) shodan(ctx context.Context, q Query) ([]Result, error) {
	key := c.secret("shodan", "api_key", c.cfg.ShodanKey)
	cacheKey := "shodan:" + q.String()
	if res, ok := c.cached(ctx, cacheKey); ok {
		return res, nil
	}
	var query string
	switch {
	case q.IP != "":
		query = "ip:" + q.IP
	case q.CIDR != "":
		query = "net:" + q.CIDR
	default:
		query = "hostname:" + q.Domain
	}
	u := "https://api.shodan.io/shodan/host/search?key=" + url.QueryEscape(key) + "&query=" + url.QueryEscape(query)
	var body struct {
		Matches []struct {
			IPStr     string   `json:"ip_str"`
			Port      int      `json:"port"`
			Product   string   `json:"product"`
			Data      string   `json:"data"`
			Hostnames []string `json:"hostnames"`
			Timestamp string   `json:"timestamp"`
			SSL       struct {
				Cert struct {
					Subject string `json:"subject"`
				} `json:"cert"`
			} `json:"ssl"`
		} `json:"matches"`
	}
	if err := c.getJSON(ctx, u, nil, &body); err != nil {
		return nil, err
	}
	var out []Result
	for _, m := range body.Matches {
		out = append(out, Result{
			Provider: "shodan", IP: m.IPStr, Port: m.Port, Service: m.Product,
			Banner: truncate(m.Data, 512), Cert: m.SSL.Cert.Subject,
			Hostnames: m.Hostnames, LastSeen: m.Timestamp,
		})
	}
	c.store(ctx, cacheKey, out)
	return out, nil
}

func (c *Client) censys(ctx context.Context, q Query) ([]Result, error) {
	id := c.secret("censys", "api_id", c.cfg.CensysID)
	secret := c.secret("censys", "api_secret", c.cfg.CensysSecret)
	cacheKey := "censys:" + q.String()
	if res, ok := c.cached(ctx, cacheKey); ok {
		return res, nil
	}
	var query string
	switch {
	case q.IP != "":
		query = "ip:" + q.IP
	case q.CIDR != "":
		query = "ip:" + q.CIDR
	default:
		query = "names:" + q.Domain
	}
	u := "https://search.censys.io/api/v2/hosts/search?q=" + url.QueryEscape(query) + "&per_page=100"
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
	var body struct {
		Result struct {
			Hits []struct {
				IP       string   `json:"ip"`
				Names    []string `json:"names"`
				Services []struct {
					Port        int    `json:"port"`
					ServiceName string `json:"service_name"`
					Banner      string `json:"banner"`
					Certificate string `json:"certificate"`
				} `json:"services"`
				LastUpdated string `json:"last_updated_at"`
			} `json:"hits"`
		} `json:"result"`
	}
	if err := c.getJSON(ctx, u, map[string]string{"Authorization": auth}, &body); err != nil {
		return nil, err
	}
	var out []Result
	for _, h := range body.Result.Hits {
		for _, s := range h.Services {
			out = append(out, Result{
				Provider: "censys", IP: h.IP, Port: s.Port, Service: s.ServiceName,
				Banner: truncate(s.Banner, 512), Cert: s.Certificate,
				Hostnames: h.Names, LastSeen: h.LastUpdated,
			})
		}
	}
	c.store(ctx, cacheKey, out)
	return out, nil
}

func (c *Client) fofa(ctx context.Context, q Query) ([]Result, error) {
	email := c.secret("fofa", "email", c.cfg.FofaEmail)
	key := c.secret("fofa", "api_key", c.cfg.FofaKey)
	cacheKey := "fofa:" + q.String()
	if res, ok := c.cached(ctx, cacheKey); ok {
		return res, nil
	}
	var query string
	switch {
	case q.IP != "":
		query = "ip=\"" + q.IP + "\""
	case q.CIDR != "":
		query = "ip=\"" + q.CIDR + "\""
	default:
		query = "domain=\"" + q.Domain + "\""
	}
	qb := base64.StdEncoding.EncodeToString([]byte(query))
	u := "https://fofa.info/api/v1/search/all?email=" + url.QueryEscape(email) + "&key=" + url.QueryEscape(key) + "&qbase64=" + url.QueryEscape(qb) + "&size=100&fields=host,ip,port,protocol,title,server,lastupdatetime"
	var body struct {
		Error   bool       `json:"error"`
		ErrMsg  string     `json:"errmsg"`
		Results [][]string `json:"results"`
	}
	if err := c.getJSON(ctx, u, nil, &body); err != nil {
		return nil, err
	}
	if body.Error {
		if strings.Contains(strings.ToLower(body.ErrMsg), "quota") || strings.Contains(strings.ToLower(body.ErrMsg), "limit") {
			return nil, fmt.Errorf("%w: %s", ErrQuotaExhausted, body.ErrMsg)
		}
		return nil, fmt.Errorf("osint: fofa: %s", body.ErrMsg)
	}
	var out []Result
	for _, row := range body.Results {
		r := Result{Provider: "fofa"}
		if len(row) > 0 {
			r.Hostnames = []string{row[0]}
		}
		if len(row) > 1 {
			r.IP = row[1]
		}
		if len(row) > 2 {
			r.Port, _ = strconv.Atoi(row[2])
		}
		if len(row) > 3 {
			r.Service = row[3]
		}
		if len(row) > 4 {
			r.Banner = truncate(row[4], 512)
		}
		if len(row) > 6 {
			r.LastSeen = row[6]
		}
		out = append(out, r)
	}
	c.store(ctx, cacheKey, out)
	return out, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// Ingest writes passive observations into the asset graph BEFORE any direct
// contact with the target. Ports are attached to the IP asset and non-web
// services become other-service assets.
func Ingest(as *db.AssetStore, results []Result, taskID int64) error {
	if as == nil {
		return nil
	}
	type agg struct {
		ports   []db.PortService
		domains map[string]struct{}
	}
	byIP := map[string]*agg{}
	for _, r := range results {
		if strings.TrimSpace(r.IP) == "" {
			continue
		}
		a := byIP[r.IP]
		if a == nil {
			a = &agg{domains: map[string]struct{}{}}
			byIP[r.IP] = a
		}
		if r.Port > 0 {
			a.ports = append(a.ports, db.PortService{Port: r.Port, Service: r.Service})
		}
		for _, h := range r.Hostnames {
			if h != "" {
				a.domains[h] = struct{}{}
			}
		}
	}
	for ip, a := range byIP {
		var domains []string
		for d := range a.domains {
			domains = append(domains, d)
		}
		if _, err := as.UpsertIP(db.UpsertIPReq{IP: ip, BoundDomains: domains, OpenPorts: a.ports, TaskID: taskID}); err != nil {
			return err
		}
		for _, p := range a.ports {
			if p.Port <= 0 || isWeb(p.Service) {
				continue
			}
			_, _ = as.UpsertOtherService(db.UpsertOtherServiceReq{IP: ip, Port: p.Port, ServiceName: p.Service, TaskID: taskID})
		}
	}
	return nil
}

func isWeb(service string) bool {
	s := strings.ToLower(service)
	return strings.Contains(s, "http") || s == "https" || s == "http"
}
