package enrich

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
)

// TakeoverFingerprint describes one third-party service that is commonly
// vulnerable to subdomain takeover.
type TakeoverFingerprint struct {
	Service     string   `json:"service"`
	CNAMESuffix []string `json:"cname_suffixes"`
	BodyMarkers []string `json:"body_markers"`
}

// TakeoverFingerprints is the built-in fingerprint table. It is data, not
// control flow: matching a CNAME only marks a candidate, and confirmation still
// requires the service-specific body marker.
var TakeoverFingerprints = []TakeoverFingerprint{
	{Service: "GitHub Pages", CNAMESuffix: []string{"github.io"}, BodyMarkers: []string{"there isn't a github pages site here", "for root urls (like http://example.com) you must provide an index.html file"}},
	{Service: "Heroku", CNAMESuffix: []string{"herokuapp.com", "herokussl.com"}, BodyMarkers: []string{"no such app", "there's nothing here, yet"}},
	{Service: "Shopify", CNAMESuffix: []string{"myshopify.com"}, BodyMarkers: []string{"sorry, this shop is currently unavailable"}},
	{Service: "Fastly", CNAMESuffix: []string{"fastly.net", "fastlylb.net"}, BodyMarkers: []string{"fastly error: unknown domain"}},
	{Service: "Azure Traffic Manager", CNAMESuffix: []string{"trafficmanager.net"}, BodyMarkers: []string{"404 web site not found"}},
	{Service: "Azure App Service", CNAMESuffix: []string{"azurewebsites.net", "cloudapp.azure.com", "azurefd.net"}, BodyMarkers: []string{"404 web site not found", "error 404"}},
	{Service: "AWS S3", CNAMESuffix: []string{"s3.amazonaws.com", "s3-website"}, BodyMarkers: []string{"nosuchbucket", "the specified bucket does not exist"}},
	{Service: "AWS CloudFront", CNAMESuffix: []string{"cloudfront.net"}, BodyMarkers: []string{"the request could not be satisfied", "bad request"}},
	{Service: "Pantheon", CNAMESuffix: []string{"pantheonsite.io"}, BodyMarkers: []string{"the gods are wise, but do not know of the site which you seek"}},
	{Service: "WordPress.com", CNAMESuffix: []string{"wordpress.com"}, BodyMarkers: []string{"doesn’t exist", "doesn't exist"}},
	{Service: "Netlify", CNAMESuffix: []string{"netlify.app", "netlify.com"}, BodyMarkers: []string{"not found - request id"}},
	{Service: "Vercel", CNAMESuffix: []string{"vercel.app", "now.sh"}, BodyMarkers: []string{"the deployment could not be found"}},
	{Service: "Bitbucket", CNAMESuffix: []string{"bitbucket.io"}, BodyMarkers: []string{"repository not found"}},
	{Service: "Tumblr", CNAMESuffix: []string{"tumblr.com"}, BodyMarkers: []string{"there's nothing here", "whatever you were looking for doesn't currently exist"}},
	{Service: "Zendesk", CNAMESuffix: []string{"zendesk.com"}, BodyMarkers: []string{"help center closed"}},
	{Service: "Surge", CNAMESuffix: []string{"surge.sh"}, BodyMarkers: []string{"project not found"}},
}

// MatchTakeoverCNAME returns the fingerprint whose service suffix matches the
// CNAME, if any. Matching is case-insensitive and suffix-based.
func MatchTakeoverCNAME(cname string) (TakeoverFingerprint, bool) {
	c := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cname), "."))
	if c == "" {
		return TakeoverFingerprint{}, false
	}
	for _, fp := range TakeoverFingerprints {
		for _, suffix := range fp.CNAMESuffix {
			s := strings.ToLower(suffix)
			if c == s || strings.HasSuffix(c, "."+s) || strings.Contains(c, s) {
				return fp, true
			}
		}
	}
	return TakeoverFingerprint{}, false
}

// MatchTakeoverBody reports whether body carries one of the fingerprint's
// service-specific markers.
func MatchTakeoverBody(fp TakeoverFingerprint, body string) bool {
	b := strings.ToLower(body)
	for _, m := range fp.BodyMarkers {
		if m != "" && strings.Contains(b, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

// TakeoverResult is the outcome of checking one host.
type TakeoverResult struct {
	Host         string `json:"host"`
	CNAME        string `json:"cname,omitempty"`
	Service      string `json:"service,omitempty"`
	Status       string `json:"status"` // confirmed | vulnerable | not_vulnerable | unknown
	Detail       string `json:"detail,omitempty"`
	ConfirmedURL string `json:"confirmed_url,omitempty"`
}

// DetectTakeover resolves host's CNAME, matches it against the fingerprint
// table, and (for a match) makes one confirmation request through the engine's
// egress-governed HTTP client. The verdict is written back to the asset graph.
func (e *Engine) DetectTakeover(ctx context.Context, host string) (*TakeoverResult, error) {
	res := &TakeoverResult{Host: host, Status: "unknown"}
	cnames, err := e.cnames(ctx, host)
	if err != nil || len(cnames) == 0 {
		res.Detail = "no CNAME record"
		e.storeTakeover(res)
		return res, nil
	}
	res.CNAME = cnames[0]
	fp, ok := MatchTakeoverCNAME(res.CNAME)
	if !ok {
		res.Status = "not_vulnerable"
		res.Detail = "CNAME does not match a known vulnerable service"
		e.storeTakeover(res)
		return res, nil
	}
	res.Service = fp.Service
	for _, scheme := range []string{"https", "http"} {
		u := scheme + "://" + host + "/"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := e.client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
		resp.Body.Close()
		if MatchTakeoverBody(fp, string(body)) {
			res.Status = "confirmed"
			res.Detail = "service error page matched " + fp.Service
			res.ConfirmedURL = u
			e.storeTakeover(res)
			return res, nil
		}
	}
	res.Status = "vulnerable"
	res.Detail = "CNAME points at " + fp.Service + " but no confirmation marker was seen"
	e.storeTakeover(res)
	return res, nil
}

func (e *Engine) storeTakeover(res *TakeoverResult) {
	if e == nil || e.as == nil || res == nil {
		return
	}
	_ = e.as.SetSubdomainTakeover(res.Host, res.Status, res.Detail)
}

func (e *Engine) cnames(ctx context.Context, host string) ([]string, error) {
	if e != nil && e.resolv != nil {
		data, err := e.resolv.QueryMultiple(host)
		if err == nil && data != nil && len(data.CNAME) > 0 {
			return data.CNAME, nil
		}
	}
	c, err := net.DefaultResolver.LookupCNAME(ctx, host)
	if err != nil {
		return nil, err
	}
	c = strings.TrimSuffix(c, ".")
	if c == "" || strings.EqualFold(c, strings.TrimSuffix(host, ".")) {
		return nil, nil
	}
	return []string{c}, nil
}
