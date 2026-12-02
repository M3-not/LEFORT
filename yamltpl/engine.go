package yamltpl

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/scan"
)

// Doer performs one HTTP request. *http.Client satisfies it; the host injects a
// client whose transport is governed by the egress layer, so every template
// request is paced and proxied exactly like the rest of ARTEX's target traffic.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Resolver resolves DNS answers for DNS templates.
type Resolver interface {
	LookupCNAME(ctx context.Context, host string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Engine executes templates.
type Engine struct {
	Doer     Doer
	Resolver Resolver
	MaxBody  int64
}

// DefaultMaxBody caps how much of a response body is buffered.
const DefaultMaxBody = 1 << 20

// Execute runs one template against target and returns its findings. A single
// request failure does not abort the template: the next path is tried, and the
// first hard error is returned only when nothing could be evaluated.
func (e *Engine) Execute(ctx context.Context, t *Template, target string) ([]scan.Finding, error) {
	if t == nil {
		return nil, fmt.Errorf("yamltpl: nil template")
	}
	base, hostname, host, err := targetParts(target)
	if err != nil {
		return nil, err
	}
	maxBody := e.MaxBody
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	var out []scan.Finding
	var firstErr error
	for _, req := range t.HTTP {
		if e.Doer == nil {
			return nil, fmt.Errorf("yamltpl: no HTTP doer configured")
		}
		paths := req.Path
		if len(paths) == 0 {
			paths = []string{"{{BaseURL}}/"}
		}
		for _, p := range paths {
			f, err := e.doHTTP(ctx, t, req, subst(p, base, hostname, host), maxBody)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if f != nil {
				out = append(out, *f)
			}
		}
	}
	for _, req := range t.DNS {
		f, err := e.doDNS(ctx, t, req, hostname)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if f != nil {
			out = append(out, *f)
		}
	}
	if len(out) == 0 && firstErr != nil && len(t.HTTP) == 0 && len(t.DNS) == 0 {
		return nil, firstErr
	}
	return out, nil
}

func targetParts(target string) (base, hostname, host string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", "", fmt.Errorf("yamltpl: empty target")
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return "", "", "", fmt.Errorf("yamltpl: invalid target %q", target)
	}
	base = u.Scheme + "://" + u.Host
	return base, u.Hostname(), u.Host, nil
}

func subst(s, base, hostname, host string) string {
	r := strings.NewReplacer(
		"{{BaseURL}}", base,
		"{{RootURL}}", base,
		"{{Hostname}}", hostname,
		"{{FQDN}}", hostname,
		"{{Host}}", host,
	)
	return r.Replace(s)
}

func (e *Engine) doHTTP(ctx context.Context, t *Template, req HTTPRequest, rawURL string, maxBody int64) (*scan.Finding, error) {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if !strings.Contains(rawURL, "://") {
		return nil, fmt.Errorf("yamltpl: %s: invalid path %q", t.ID, rawURL)
	}
	var body io.Reader
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	hr, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	for k, v := range req.Headers {
		hr.Header.Set(k, v)
	}
	resp, err := e.Doer.Do(hr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	bodyText := string(raw)
	headerText := headerString(resp.Header)
	ok, err := evalMatchers(req.Matchers, req.MatchersCondition, resp.StatusCode, bodyText, headerText)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	extracted := runExtractors(req.Extractors, bodyText, headerText)
	return &scan.Finding{
		Source:      "yamltpl",
		TemplateID:  t.ID,
		Name:        t.Info.Name,
		Severity:    normalizeSeverity(t.Info.Severity),
		Description: t.Info.Description,
		CVE:         firstUpper(t.Info.Classification.CVEID),
		CWE:         first(t.Info.Classification.CWEID),
		CVSSScore:   t.Info.Classification.CVSSScore,
		CVSSVector:  t.Info.Classification.CVSSMetrics,
		Tags:        t.Info.Tags,
		MatchedAt:   rawURL,
		Host:        hr.URL.Hostname(),
		Extracted:   extracted,
		Request:     requestString(hr, req.Body),
		Response:    responseString(resp, bodyText),
	}, nil
}

func (e *Engine) doDNS(ctx context.Context, t *Template, req DNSRequest, hostname string) (*scan.Finding, error) {
	if e.Resolver == nil {
		return nil, fmt.Errorf("yamltpl: no DNS resolver configured")
	}
	name := subst(req.Name, "", hostname, hostname)
	if strings.TrimSpace(name) == "" {
		name = hostname
	}
	var answers []string
	switch strings.ToUpper(strings.TrimSpace(req.Type)) {
	case "CNAME":
		cs, err := e.Resolver.LookupCNAME(ctx, name)
		if err != nil {
			return nil, err
		}
		answers = cs
	default:
		hs, err := e.Resolver.LookupHost(ctx, name)
		if err != nil {
			return nil, err
		}
		answers = hs
	}
	answer := strings.Join(answers, "\n")
	ok, err := evalMatchers(req.Matchers, req.MatchersCondition, 0, answer, answer)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	return &scan.Finding{
		Source:      "yamltpl",
		TemplateID:  t.ID,
		Name:        t.Info.Name,
		Severity:    normalizeSeverity(t.Info.Severity),
		Description: t.Info.Description,
		CVE:         firstUpper(t.Info.Classification.CVEID),
		CWE:         first(t.Info.Classification.CWEID),
		CVSSScore:   t.Info.Classification.CVSSScore,
		CVSSVector:  t.Info.Classification.CVSSMetrics,
		Tags:        t.Info.Tags,
		MatchedAt:   name,
		Host:        hostname,
		Extracted:   answers,
		Response:    answer,
	}, nil
}

func evalMatchers(ms []Matcher, cond string, status int, body, header string) (bool, error) {
	if len(ms) == 0 {
		return false, nil
	}
	and := strings.EqualFold(strings.TrimSpace(cond), "and")
	for _, m := range ms {
		ok, err := evalMatcher(m, status, body, header)
		if err != nil {
			return false, err
		}
		if and && !ok {
			return false, nil
		}
		if !and && ok {
			return true, nil
		}
	}
	return and, nil
}

func evalMatcher(m Matcher, status int, body, header string) (bool, error) {
	part := strings.ToLower(strings.TrimSpace(m.Part))
	text := body
	switch part {
	case "header":
		text = header
	case "all":
		text = body + "\n" + header
	case "answer", "body", "":
	default:
		text = body
	}
	var ok bool
	switch strings.ToLower(strings.TrimSpace(m.Type)) {
	case "status":
		for _, s := range m.Status {
			if s == status {
				ok = true
				break
			}
		}
	case "size":
		ok = len(body) == m.Size
	case "word":
		ok = matchWords(m.Words, text, m.Condition)
	case "regex":
		var err error
		ok, err = matchRegex(m.Regex, text, m.Condition)
		if err != nil {
			return false, err
		}
	default:
		return false, fmt.Errorf("yamltpl: unknown matcher type %q", m.Type)
	}
	if m.Negative {
		ok = !ok
	}
	return ok, nil
}

func matchWords(words []string, text, cond string) bool {
	if len(words) == 0 {
		return false
	}
	and := strings.EqualFold(strings.TrimSpace(cond), "and")
	for _, w := range words {
		hit := strings.Contains(text, w)
		if and && !hit {
			return false
		}
		if !and && hit {
			return true
		}
	}
	return and
}

func matchRegex(pats []string, text, cond string) (bool, error) {
	if len(pats) == 0 {
		return false, nil
	}
	and := strings.EqualFold(strings.TrimSpace(cond), "and")
	for _, p := range pats {
		re, err := regexp.Compile(p)
		if err != nil {
			return false, fmt.Errorf("yamltpl: invalid regex %q: %w", p, err)
		}
		hit := re.MatchString(text)
		if and && !hit {
			return false, nil
		}
		if !and && hit {
			return true, nil
		}
	}
	return and, nil
}

func runExtractors(xs []Extractor, body, header string) []string {
	var out []string
	for _, x := range xs {
		text := body
		switch strings.ToLower(strings.TrimSpace(x.Part)) {
		case "header":
			text = header
		case "all":
			text = body + "\n" + header
		}
		switch strings.ToLower(strings.TrimSpace(x.Type)) {
		case "word":
			for _, w := range x.Words {
				if strings.Contains(text, w) {
					out = append(out, w)
				}
			}
		default:
			for _, p := range x.Regex {
				re, err := regexp.Compile(p)
				if err != nil {
					continue
				}
				for _, m := range re.FindAllStringSubmatch(text, -1) {
					if x.Group >= 0 && x.Group < len(m) {
						out = append(out, m[x.Group])
					} else if len(m) > 0 {
						out = append(out, m[0])
					}
				}
			}
		}
	}
	return out
}

func headerString(h http.Header) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(strings.ToLower(k))
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\n")
		}
	}
	return strings.ToLower(b.String())
}

func requestString(r *http.Request, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\n", r.Method, r.URL.String())
	for k, vs := range r.Header {
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	if body != "" {
		b.WriteString("\n")
		b.WriteString(body)
	}
	return b.String()
}

func responseString(resp *http.Response, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d\n", resp.StatusCode)
	for k, vs := range resp.Header {
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	b.WriteString("\n")
	b.WriteString(body)
	return b.String()
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(s))
	}
	return "low"
}

func first(in []string) string {
	if len(in) == 0 {
		return ""
	}
	return in[0]
}

func firstUpper(in []string) string {
	if len(in) == 0 {
		return ""
	}
	return strings.ToUpper(in[0])
}

// compile-time guard that *http.Client satisfies Doer.
var _ Doer = (*http.Client)(nil)
