package yamltpl

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fakeDoer struct {
	status int
	header http.Header
	body   string
}

func (f fakeDoer) Do(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: f.status,
		Header:     f.header,
		Body:       io.NopCloser(strings.NewReader(f.body)),
	}, nil
}

type fakeResolver struct {
	cname []string
	host  []string
}

func (f fakeResolver) LookupCNAME(context.Context, string) ([]string, error) { return f.cname, nil }
func (f fakeResolver) LookupHost(context.Context, string) ([]string, error)  { return f.host, nil }

func TestExecuteNegativeHeaderMatcher(t *testing.T) {
	tpl, err := Parse([]byte(`
id: missing-headers
info:
  name: Missing headers
  severity: low
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: header
        words: ["x-frame-options"]
        negative: true
`))
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Doer: fakeDoer{status: 200, header: http.Header{"Content-Type": {"text/html"}}, body: "ok"}}
	fs, err := e.Execute(context.Background(), tpl, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(fs))
	}
	if fs[0].MatchedAt != "http://example.test/" {
		t.Fatalf("MatchedAt = %q", fs[0].MatchedAt)
	}
}

func TestExecutePresentHeaderSuppresses(t *testing.T) {
	tpl, _ := Parse([]byte(`
id: missing-headers
info: {name: Missing headers, severity: low}
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: word
        part: header
        words: ["x-frame-options"]
        negative: true
`))
	e := &Engine{Doer: fakeDoer{status: 200, header: http.Header{"X-Frame-Options": {"DENY"}}, body: "ok"}}
	fs, _ := e.Execute(context.Background(), tpl, "example.test")
	if len(fs) != 0 {
		t.Fatalf("expected no finding when header present, got %d", len(fs))
	}
}

func TestExecuteRegexExtractor(t *testing.T) {
	tpl, _ := Parse([]byte(`
id: panel
info: {name: Panel, severity: medium}
http:
  - path: ["{{BaseURL}}/admin"]
    matchers:
      - type: regex
        part: body
        regex: ["(?i)admin login"]
    extractors:
      - type: regex
        part: body
        regex: ["<title>(.*?)</title>"]
        group: 1
`))
	e := &Engine{Doer: fakeDoer{status: 200, header: http.Header{}, body: "<title>Admin Login</title>"}}
	fs, err := e.Execute(context.Background(), tpl, "https://example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || len(fs[0].Extracted) != 1 || fs[0].Extracted[0] != "Admin Login" {
		t.Fatalf("unexpected finding: %+v", fs)
	}
}

func TestExecuteDNSMatcher(t *testing.T) {
	tpl, _ := Parse([]byte(`
id: takeover
info: {name: Takeover, severity: high, tags: [takeover]}
dns:
  - name: "{{FQDN}}"
    type: CNAME
    matchers:
      - type: word
        part: answer
        words: ["github.io"]
`))
	e := &Engine{Resolver: fakeResolver{cname: []string{"victim.github.io"}}}
	fs, err := e.Execute(context.Background(), tpl, "sub.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].VulnClass() != "subdomain_takeover" {
		t.Fatalf("unexpected finding: %+v", fs)
	}
}
