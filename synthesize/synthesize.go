// Package synthesize turns an OpenAPI document or HAR capture into Nuclei YAML
// templates. It asks the configured LLM for one template per endpoint, validates
// the YAML against the Nuclei template shape, and writes the result under
// workRoot/templates/generated/ where the existing Nuclei runner already looks.
package synthesize

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intel"
	"github.com/Autumn-27/norma/llm"
	"gopkg.in/yaml.v3"
)

// Completer is the subset of an LLM provider this package needs.
type Completer interface {
	Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

// Generator produces Nuclei templates.
type Generator struct {
	Completer Completer
	WorkRoot  string
	Client    *http.Client
}

// New builds a generator rooted at workRoot.
func New(workRoot string, c Completer) *Generator {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second}
	return &Generator{Completer: c, WorkRoot: workRoot, Client: &http.Client{Transport: egress.Dynamic("synthesize", tr), Timeout: 30 * time.Second}}
}

// GenerateTemplates parses an OpenAPI document and writes one template per
// endpoint. It returns the written paths.
func (g *Generator) GenerateTemplates(ctx context.Context, spec []byte, source string) ([]string, error) {
	parsed, err := intel.ParseSpec(spec)
	if err != nil {
		return nil, fmt.Errorf("synthesize: parse spec: %w", err)
	}
	var paths []string
	for _, ep := range parsed.Endpoints {
		body, err := g.templateFor(ctx, parsed.BaseURL, ep)
		if err != nil {
			return paths, err
		}
		p, err := g.write(ep.Method, ep.Path, body)
		if err != nil {
			return paths, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}

// GenerateFromHAR parses a HAR capture and writes one template per request.
func (g *Generator) GenerateFromHAR(ctx context.Context, har []byte) ([]string, error) {
	var doc struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method string `json:"method"`
					URL    string `json:"url"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(har, &doc); err != nil {
		return nil, fmt.Errorf("synthesize: parse HAR: %w", err)
	}
	var paths []string
	for _, e := range doc.Log.Entries {
		ep := intel.Endpoint{Method: e.Request.Method, Path: e.Request.URL}
		body, err := g.templateFor(ctx, "", ep)
		if err != nil {
			return paths, err
		}
		p, err := g.write(ep.Method, ep.Path, body)
		if err != nil {
			return paths, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}

func (g *Generator) templateFor(ctx context.Context, base string, ep intel.Endpoint) ([]byte, error) {
	if g.Completer == nil {
		return fallbackTemplate(base, ep), nil
	}
	prompt := fmt.Sprintf("Write one valid Nuclei YAML template for this endpoint. Output YAML only, no markdown fences.\nBase URL: %s\nMethod: %s\nPath: %s\nSummary: %s\nParameters: %v\nRisk notes: %v", base, ep.Method, ep.Path, ep.Summary, ep.Params, ep.RiskNotes)
	req := llm.CompletionRequest{
		System:    []string{"You write Nuclei templates. Output only YAML."},
		Messages:  []llm.Message{llm.UserText(prompt)},
		MaxTokens: 1200,
	}
	msg, _, _, err := g.Completer.Complete(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("synthesize: llm: %w", err)
	}
	body := extractYAML(msg.Text())
	if err := ValidateTemplate(body); err != nil {
		return nil, fmt.Errorf("synthesize: generated template invalid: %w", err)
	}
	return body, nil
}

var fence = regexp.MustCompile("(?s)^```(?:yaml|yml)?\\s*(.*?)\\s*```$")

func extractYAML(s string) []byte {
	s = strings.TrimSpace(s)
	if m := fence.FindStringSubmatch(s); m != nil {
		s = m[1]
	}
	return []byte(s)
}

// ValidateTemplate checks the minimum Nuclei template shape.
func ValidateTemplate(body []byte) error {
	var doc map[string]any
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return err
	}
	if s, _ := doc["id"].(string); strings.TrimSpace(s) == "" {
		return fmt.Errorf("missing id")
	}
	if _, ok := doc["info"].(map[string]any); !ok {
		return fmt.Errorf("missing info")
	}
	reqs, _ := doc["requests"].([]any)
	httpReq, _ := doc["http"].([]any)
	if len(reqs) == 0 && len(httpReq) == 0 {
		return fmt.Errorf("missing requests/http")
	}
	return nil
}

func fallbackTemplate(base string, ep intel.Endpoint) []byte {
	target := ep.Path
	if base != "" {
		target = strings.TrimRight(base, "/") + "/" + strings.TrimLeft(ep.Path, "/")
	}
	id := sanitize(ep.Method + "-" + ep.Path)
	body := fmt.Sprintf(`id: %s

info:
  name: %s %s
  author: artex
  severity: info

http:
  - method: %s
    path:
      - "%s"
    matchers:
      - type: status
        status:
          - 200
`, id, strings.ToUpper(ep.Method), ep.Path, strings.ToUpper(ep.Method), target)
	return []byte(body)
}

func (g *Generator) write(method, path string, body []byte) (string, error) {
	dir := filepath.Join(g.WorkRoot, "templates", "generated")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := sanitize(method+"-"+path) + ".yaml"
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, body, 0o644); err != nil {
		return "", err
	}
	return p, nil
}

var unsafeName = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitize(s string) string {
	s = unsafeName.ReplaceAllString(strings.TrimSpace(s), "-")
	s = strings.Trim(s, "-.")
	if s == "" {
		s = "template"
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// ReadSpec loads a spec from a path or URL through the egress client.
func (g *Generator) ReadSpec(ctx context.Context, source string) ([]byte, error) {
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if err != nil {
			return nil, err
		}
		resp, err := g.Client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	}
	return os.ReadFile(source)
}
