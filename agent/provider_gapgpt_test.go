package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGapGPTConfigDefaults(t *testing.T) {
	c := ConfigFrom("gapgpt", "", "", "sk-test", "")
	if c.Format != llm.FormatOpenAI || c.Provider() != "gapgpt" {
		t.Fatalf("format/provider = %v/%q", c.Format, c.Provider())
	}
	if c.BaseURL != DefaultGapGPTBaseURL {
		t.Fatalf("base URL = %q", c.BaseURL)
	}
	if c.Model != "gpt-4o-mini" {
		t.Fatalf("model = %q", c.Model)
	}
	if !c.NeedsAPIKey() {
		t.Fatal("GapGPT must require an API key")
	}
	// A full endpoint URL is tolerated.
	d := ConfigFrom("gapgpt", "m", DefaultGapGPTBaseURL+"/chat/completions", "k", "")
	if d.BaseURL != DefaultGapGPTBaseURL {
		t.Fatalf("trimmed base URL = %q", d.BaseURL)
	}
}

func TestGapGPTCompleteUsesOpenAIWireFormat(t *testing.T) {
	var gotPath, gotAuth, gotModel string
	body := `{"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`
	c := ConfigFrom("gapgpt", "gpt-4o-mini", "https://gapgpt.test/v1", "sk-test", "")
	c.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		var req struct {
			Model string `json:"model"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &req)
		gotModel = req.Model
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})}
	p, err := c.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	msg, _, usage, err := p.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("hi")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text() != "hello" {
		t.Fatalf("msg = %+v", msg)
	}
	if usage.InputTokens != 3 || usage.OutputTokens != 2 {
		t.Fatalf("usage = %+v", usage)
	}
	if gotPath != "/v1/chat/completions" || gotAuth != "Bearer sk-test" || gotModel != "gpt-4o-mini" {
		t.Fatalf("request path=%q auth=%q model=%q", gotPath, gotAuth, gotModel)
	}
}
