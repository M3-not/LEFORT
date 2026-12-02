package evasion

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// ATTACK techniques reported with evasion findings.
const (
	ATTACKDefenseEvasion = "T1562" // Impair Defenses
	ATTACKWebProtocol    = "T1071.001"
)

// Probe is one controlled, benign request used to elicit a WAF response.
type Probe struct {
	Name   string
	Path   string
	Query  string
	Header http.Header
}

// DefaultProbes are low-impact requests that commonly trip a WAF's signature
// engine without exploiting anything: a traversal marker, an XSS marker and a
// SQL marker in a query value.
func DefaultProbes() []Probe {
	return []Probe{
		{Name: "baseline", Path: "/"},
		{Name: "traversal", Path: "/", Query: "file=../../etc/passwd"},
		{Name: "xss", Path: "/", Query: "q=%3Cscript%3Ealert(1)%3C/script%3E"},
		{Name: "sqli", Path: "/", Query: "id=1%27%20OR%20%271%27%3D%271"},
	}
}

// Result is the outcome of fingerprinting one target.
type Result struct {
	Target   string   `json:"target"`
	Vendor   Vendor   `json:"vendor"`
	Score    int      `json:"score"`
	Blocked  bool     `json:"blocked"`
	Evidence string   `json:"evidence"`
	ATTACK   []string `json:"attack"`
}

// Detector fingerprints a target through the egress-governed HTTP client.
type Detector struct {
	Client      *http.Client
	Fingerprint *Fingerprint
	Probes      []Probe
}

// New builds a detector whose client routes through egress.
func New() *Detector {
	base := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, // authorized probe
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Detector{
		Client:      &http.Client{Transport: egress.Dynamic("evasion", base), Timeout: 20 * time.Second},
		Fingerprint: DefaultFingerprints(),
		Probes:      DefaultProbes(),
	}
}

// Detect sends the probes and returns the highest-confidence vendor.
func (d *Detector) Detect(ctx context.Context, target string) (Result, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return Result{}, fmt.Errorf("evasion: invalid target %q", target)
	}
	res := Result{Target: target, ATTACK: []string{ATTACKDefenseEvasion, ATTACKWebProtocol}}
	for _, p := range d.Probes {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, joinProbe(u, p), nil)
		if err != nil {
			continue
		}
		for k, vs := range p.Header {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		resp, err := d.Client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		vendor, score := d.Fingerprint.Detect(resp.StatusCode, resp.Header, body)
		if score > res.Score {
			res.Vendor, res.Score = vendor, score
			res.Evidence = fmt.Sprintf("probe=%s status=%d vendor=%s score=%d", p.Name, resp.StatusCode, vendor, score)
		}
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotAcceptable || resp.StatusCode == 429 {
			res.Blocked = true
		}
	}
	return res, nil
}

func joinProbe(base *url.URL, p Probe) string {
	u := *base
	u.Path = strings.TrimRight(u.Path, "/") + p.Path
	if p.Query != "" {
		u.RawQuery = p.Query
	}
	return u.String()
}
