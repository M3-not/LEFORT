// Package enrich is the engine-side (non-AI) asset auto-completion layer described
// in the asset model and auto-association design doc §5: an async worker pool that
// resolves domains (dnsx) and probes web assets (HTTP, through the recording proxy)
// and writes the results back into the asset graph — creating IP/port nodes,
// resolves/exposes edges, and filling attrs.dns / attrs.http. DNS is ungated; HTTP
// probing is gated by RoE (§5.2).
package enrich

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/coord"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

type jobKind int

const (
	jobDNS      jobKind = iota // resolve a domain
	jobHTTP                    // probe a web asset (site)
	jobTakeover                // CNAME -> unclaimed service check
	jobCert                    // crt.sh certificate transparency
	jobASN                     // IP -> RDAP netblock pivot
)

type job struct {
	kind jobKind
	id   int64           // asset id (domain for DNS, site for HTTP)
	arg  string          // host (DNS) or url (HTTP)
	ctx  context.Context // HTTP: carries the target scope the probe dials under
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as     *db.AssetStore
	resolv *dnsx.DNSX
	client *http.Client

	jobs   chan job
	cool   sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)
	once   sync.Once
	closed chan struct{}

	// Optional cross-package sinks. coord, if set, receives new assets from
	// certificate transparency and ASN pivots.
	coord        *coord.AssetQueue
	graphqlQueue func(url string)
	findingSink  func(host, name, severity, detail string)
	enrichers    Enrichers
}

// Enrichers toggles the additional enrichment passes.
type Enrichers struct {
	SubdomainTakeover bool
	CertTransparency  bool
	ASNPivot          bool
}

// DefaultEnrichers enables all three.
func DefaultEnrichers() Enrichers {
	return Enrichers{SubdomainTakeover: true, CertTransparency: true, ASNPivot: true}
}

const (
	cooldown    = 5 * time.Minute
	httpTimeout = 12 * time.Second
	queueSize   = 1024
)

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. Returns a usable
// engine even if the resolver fails to init (DNS becomes a no-op).
func New(as *db.AssetStore, proxy func() string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
	}
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		slog.Warn("[enrich] dnsx init failed, DNS resolution disabled", "err", err)
		resolv = nil
	}
	e := &Engine{
		as:        as,
		resolv:    resolv,
		client:    buildClient(proxy),
		jobs:      make(chan job, queueSize),
		closed:    make(chan struct{}),
		enrichers: DefaultEnrichers(),
	}
	for i := 0; i < workers; i++ {
		go e.worker()
	}
	return e
}

// SetCoordinator routes new assets from certificate transparency and ASN
// pivots into the coordinated asset queue.
func (e *Engine) SetCoordinator(q *coord.AssetQueue) {
	if e != nil {
		e.coord = q
	}
}

// SetGraphQLQueue installs the callback that queues a detected GraphQL endpoint
// for graphql_audit.
func (e *Engine) SetGraphQLQueue(fn func(url string)) {
	if e != nil {
		e.graphqlQueue = fn
	}
}

// SetFindingSink installs the callback that receives a HIGH finding (currently
// subdomain takeover).
func (e *Engine) SetFindingSink(fn func(host, name, severity, detail string)) {
	if e != nil {
		e.findingSink = fn
	}
}

// SetEnrichers replaces the enabled enrichment passes.
func (e *Engine) SetEnrichers(en Enrichers) {
	if e != nil {
		e.enrichers = en
	}
}

// CheckSubdomainTakeover enqueues a CNAME takeover check for host.
func (e *Engine) CheckSubdomainTakeover(id int64, host string) {
	if e == nil || !e.enrichers.SubdomainTakeover {
		return
	}
	e.enqueue(job{jobTakeover, id, host, nil})
}

// CertTransparency enqueues a crt.sh lookup for domain.
func (e *Engine) CertTransparency(domain string) {
	if e == nil || !e.enrichers.CertTransparency {
		return
	}
	e.enqueue(job{jobCert, 0, domain, nil})
}

// ASNPivot enqueues an RDAP/BGP pivot for ip.
func (e *Engine) ASNPivot(ip string) {
	if e == nil || !e.enrichers.ASNPivot {
		return
	}
	e.enqueue(job{jobASN, 0, ip, nil})
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live) and skips
// TLS verification (the proxy re-signs with its MITM CA; targets are often
// self-signed — this is a pentest probe). Every connection goes through
// intercept.PinnedDialer, under the target scope of the request's context.
// When the scope's gate is on, the probe
// connects to the target itself, without the proxy, so that the dialer decides
// on the target and connects only to the addresses a pin covers. Every request
// goes through the egress governor current at that request (the noise profile;
// off by default), so a changed profile applies without rebuilding the client.
func buildClient(proxy func() string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
		DialContext:         intercept.PinnedDialer("enrich", false),
	}
	if proxy != nil {
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if intercept.GateOn(req.Context()) {
				return nil, nil // direct: the dialer decides on the target
			}
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: egress.Dynamic("enrich", tr),
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ResolveDomain enqueues a DNS resolution for a domain asset (ungated). host is the
// FQDN. No-op for an empty engine.
func (e *Engine) ResolveDomain(id int64, host string) { e.enqueue(job{jobDNS, id, host, nil}) }

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
// ctx carries the target scope of the call that asks for the probe: the probe
// connects under that scope (see buildClient).
func (e *Engine) ProbeSite(ctx context.Context, id int64, rawURL string) {
	e.enqueue(job{jobHTTP, id, rawURL, ctx})
}

func (e *Engine) enqueue(j job) {
	if e == nil || j.arg == "" || (id0(j.id) && j.kind != jobCert && j.kind != jobASN) {
		return
	}
	select {
	case e.jobs <- j:
	default: // queue full → drop (best-effort enrichment)
		slog.Warn("[enrich] enrich queue full, dropping job", "kind", j.kind, "id", j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers (idempotent).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.closed) })
}

func (e *Engine) worker() {
	for {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			if e.onCooldown(j) {
				continue
			}
			switch j.kind {
			case jobDNS:
				e.doDNS(j.id, j.arg)
			case jobHTTP:
				e.doHTTP(j.ctx, j.id, j.arg)
			case jobTakeover:
				e.doTakeover(j.arg)
			case jobCert:
				e.doCertTransparency(j.arg)
			case jobASN:
				e.doASNPivot(j.arg)
			}
		}
	}
}

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	key := string(rune(j.kind)) + ":" + itoa(j.id)
	if j.id <= 0 {
		key = string(rune(j.kind)) + ":" + j.arg
	}
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

func (e *Engine) doDNS(id int64, host string) {
	if e.resolv == nil {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	// Upsert resolved IPs into the asset store.
	for _, ip := range ips {
		_, _ = e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{host},
		})
	}
	// Record A records as subdomains if host looks like a subdomain.
	for _, a := range data.A {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "A",
			RecordValue: []string{a},
		})
	}
	for _, aaaa := range data.AAAA {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "AAAA",
			RecordValue: []string{aaaa},
		})
	}
	for _, cname := range data.CNAME {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      host,
			RecordType:  "CNAME",
			RecordValue: []string{cname},
		})
	}
	// Chain the additional passes off the DNS result: takeover checks for a
	// CNAME, certificate transparency for a domain, ASN pivots for each IP.
	if len(data.CNAME) > 0 {
		e.CheckSubdomainTakeover(id, host)
	}
	if e.enrichers.CertTransparency && strings.Contains(host, ".") {
		e.CertTransparency(host)
	}
	if e.enrichers.ASNPivot {
		for _, ip := range ips {
			e.ASNPivot(ip)
		}
	}
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (e *Engine) doHTTP(ctx context.Context, id int64, rawURL string) {
	host := hostOf(rawURL)
	if host == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return
	}
	intercept.ApplyAssessmentUserAgent(req)
	resp, err := e.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
	statusCode := resp.StatusCode
	bodyLen := int64(len(body))
	title := extractTitle(body)
	// GraphQL endpoint detection: the conventional path or the response type.
	if e.graphqlQueue != nil {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(strings.ToLower(rawURL), "/graphql") || strings.Contains(ct, "application/graphql") {
			e.graphqlQueue(rawURL)
		}
	}
	_, _ = e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:           rawURL,
		StatusCode:    &statusCode,
		ContentLength: &bodyLen,
		PageTitle:     title,
	})
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// ---- subdomain takeover ----

// takeoverFingerprints maps an unclaimed service's response marker to a label.
var takeoverFingerprints = map[string]string{
	"There isn't a GitHub Pages site here": "GitHub Pages",
	"NoSuchBucket":                         "AWS S3",
	"The specified bucket does not exist":  "AWS S3",
	"heroku | no such app":                 "Heroku",
	"Sorry, We Couldn't Find That Page":    "Pantheon",
	"project not found":                    "Surge.sh",
	"Domain not found":                     "Bitbucket",
}

func (e *Engine) doTakeover(host string) {
	if e.resolv == nil {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	for _, cname := range data.CNAME {
		target := strings.TrimSuffix(strings.TrimSpace(cname), ".")
		if target == "" {
			continue
		}
		req, err := http.NewRequest(http.MethodGet, "http://"+target, nil)
		if err != nil {
			continue
		}
		resp, err := e.client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		for marker, service := range takeoverFingerprints {
			if strings.Contains(string(body), marker) {
				if e.findingSink != nil {
					e.findingSink(host, "Subdomain takeover", "high",
						"CNAME "+target+" points at an unclaimed "+service+" service")
				}
				return
			}
		}
	}
}

// ---- certificate transparency ----

func (e *Engine) doCertTransparency(domain string) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return
	}
	u := "https://crt.sh/?q=%25." + url.QueryEscape(domain) + "&output=json"
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&rows); err != nil {
		return
	}
	seen := map[string]bool{}
	for _, r := range rows {
		for _, name := range strings.Split(r.NameValue, "\n") {
			name = strings.TrimSuffix(strings.TrimSpace(name), ".")
			if name == "" || name == domain || strings.HasPrefix(name, "*.") || seen[name] {
				continue
			}
			seen[name] = true
			_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: name, RecordType: "A", RecordValue: []string{domain}})
			if e.coord != nil {
				e.coord.Push(coord.Asset{ID: "subdomain:" + name, Kind: "subdomain", Value: name})
			}
		}
	}
}

// ---- ASN pivot ----

func (e *Engine) doASNPivot(ip string) {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return
	}
	req, err := http.NewRequest(http.MethodGet, "https://rdap.arin.net/registry/ip/"+url.PathEscape(ip), nil)
	if err != nil {
		return
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var doc struct {
		Handle string `json:"handle"`
		CIDRs  []struct {
			Length   int    `json:"length"`
			V4Prefix string `json:"v4prefix"`
			V6Prefix string `json:"v6prefix"`
		} `json:"cidr0_cidrs"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&doc); err != nil {
		return
	}
	for _, c := range doc.CIDRs {
		prefix := c.V4Prefix
		if prefix == "" {
			prefix = c.V6Prefix
		}
		if prefix == "" {
			continue
		}
		_, netw, err := net.ParseCIDR(prefix + "/" + strconv.Itoa(c.Length))
		if err != nil {
			continue
		}
		network := netw.IP.String()
		_, _ = e.as.UpsertIP(db.UpsertIPReq{IP: network, BoundDomains: []string{ip}})
		if e.coord != nil {
			e.coord.Push(coord.Asset{ID: "asn:" + doc.Handle + ":" + network, Kind: "ip", Value: network})
		}
	}
}
