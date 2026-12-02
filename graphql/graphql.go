// Package graphql audits GraphQL endpoints: introspection, batch/depth DoS,
// IDOR and broken object-level authorization, and mutation injection with the
// platform's SQLi/XSS/SSRF payload list. All requests go through egress.
package graphql

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// Payloads is the shared injection list.
var Payloads = []string{
	"' OR '1'='1",
	"1' UNION SELECT NULL--",
	"<script>alert(1)</script>",
	"\" onmouseover=\"alert(1)",
	"http://169.254.169.254/latest/meta-data/",
	"http://127.0.0.1:22/",
}

// Result is one probe outcome.
type Result struct {
	Name       string `json:"name"`
	Payload    string `json:"payload,omitempty"`
	Status     int    `json:"status"`
	Vulnerable bool   `json:"vulnerable"`
	Detail     string `json:"detail,omitempty"`
}

// Auditor probes one GraphQL endpoint.
type Auditor struct {
	Client   *http.Client
	MaxDepth int
}

// New builds an auditor whose client is governed by egress.
func New(maxDepth int) *Auditor {
	if maxDepth <= 0 {
		maxDepth = 12
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, // pentest probe
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Auditor{Client: &http.Client{Transport: egress.Dynamic("graphql", tr), Timeout: 20 * time.Second}, MaxDepth: maxDepth}
}

// Introspect runs the standard introspection query.
func (a *Auditor) Introspect(ctx context.Context, endpoint string) (map[string]any, error) {
	body := map[string]any{"query": introspectionQuery}
	var out map[string]any
	if err := a.post(ctx, endpoint, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// FuzzBatch checks depth DoS, IDOR and broken object authorization.
func (a *Auditor) FuzzBatch(ctx context.Context, endpoint string) []Result {
	var out []Result
	// Depth DoS: a deeply nested selection should be rejected, not executed.
	deep := "query{__typename"
	for i := 0; i < a.MaxDepth; i++ {
		deep += "{__typename"
	}
	deep += strings.Repeat("}", a.MaxDepth+1)
	start := time.Now()
	res := a.probe(ctx, endpoint, map[string]any{"query": deep})
	res.Name = "depth_dos"
	res.Detail = fmt.Sprintf("depth=%d elapsed=%s", a.MaxDepth, time.Since(start).Round(time.Millisecond))
	res.Vulnerable = res.Status == http.StatusOK && time.Since(start) > 2*time.Second
	out = append(out, res)

	// IDOR: sequential ids must not all return data.
	okCount := 0
	for id := 1; id <= 3; id++ {
		r := a.probe(ctx, endpoint, map[string]any{"query": fmt.Sprintf(`query{node(id:%d){id}}`, id)})
		if r.Status == http.StatusOK && strings.Contains(r.Detail, "\"data\"") {
			okCount++
		}
	}
	out = append(out, Result{Name: "idor", Status: http.StatusOK, Vulnerable: okCount == 3,
		Detail: fmt.Sprintf("%d/3 sequential ids returned data", okCount)})

	// Broken object auth: an unauthenticated request should be rejected.
	anon := a.probe(ctx, endpoint, map[string]any{"query": `query{viewer{id email}}`})
	anon.Name = "broken_object_auth"
	anon.Vulnerable = anon.Status == http.StatusOK && strings.Contains(anon.Detail, "\"data\"")
	out = append(out, anon)
	return out
}

// InjectMutation substitutes each payload into template and reports reflection
// or server errors.
func (a *Auditor) InjectMutation(ctx context.Context, endpoint, template string) []Result {
	if strings.TrimSpace(template) == "" {
		template = `mutation{update(input:{value:"{{payload}}"}){ok}}`
	}
	var out []Result
	for _, p := range Payloads {
		q := strings.ReplaceAll(template, "{{payload}}", p)
		r := a.probe(ctx, endpoint, map[string]any{"query": q})
		r.Name = "mutation_inject"
		r.Payload = p
		r.Vulnerable = r.Status == http.StatusOK && (strings.Contains(r.Detail, p) || strings.Contains(strings.ToLower(r.Detail), "sql") || strings.Contains(strings.ToLower(r.Detail), "syntax"))
		out = append(out, r)
	}
	return out
}

func (a *Auditor) probe(ctx context.Context, endpoint string, body map[string]any) Result {
	var out map[string]any
	err := a.post(ctx, endpoint, body, &out)
	raw, _ := json.Marshal(out)
	if err != nil {
		return Result{Status: 0, Detail: err.Error()}
	}
	return Result{Status: http.StatusOK, Detail: string(raw)}
}

func (a *Auditor) post(ctx context.Context, endpoint string, body map[string]any, dst any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("graphql: status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if dst != nil {
		return json.Unmarshal(b, dst)
	}
	return nil
}

const introspectionQuery = `query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name kind fields { name } } } }`
