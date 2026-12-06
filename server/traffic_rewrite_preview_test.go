package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRewritePreviewRequestHeader(t *testing.T) {
	body := `{
	  "rule": {"name":"add header","enabled":true,"phase":"request","priority":0,
	    "matchers":{"methods":["GET"],"url_regex":"^/api"},
	    "actions":[{"type":"set_header","name":"X-Test","value":"1"}],"note":""},
	  "request": {"method":"GET","url":"https://example.com/api/users","headers":{},"body":""},
	  "response": {"status":200,"headers":{},"body":""}
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules/test", strings.NewReader(body))
	rec := httptest.NewRecorder()
	(&Server{}).rewriteTestRule(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body)
	}
	var out struct {
		Changed bool `json:"changed"`
		Request struct {
			Headers map[string][]string `json:"headers"`
		} `json:"request"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Changed || len(out.Request.Headers["X-Test"]) != 1 || out.Request.Headers["X-Test"][0] != "1" {
		t.Fatalf("preview = %+v (%s)", out, rec.Body)
	}
}

func TestRewritePreviewRedirect(t *testing.T) {
	body := `{
	  "rule": {"name":"redirect","enabled":true,"phase":"response","priority":0,
	    "matchers":{"status":["200"]},
	    "actions":[{"type":"redirect","value":"https://example.org/login"}],"note":""},
	  "request": {"method":"GET","url":"https://example.com/","headers":{},"body":""},
	  "response": {"status":200,"headers":{},"body":"ok"}
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/traffic/rewrite-rules/test", strings.NewReader(body))
	rec := httptest.NewRecorder()
	(&Server{}).rewriteTestRule(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body)
	}
	var out struct {
		Response struct {
			Status  int                 `json:"status"`
			Headers map[string][]string `json:"headers"`
		} `json:"response"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Response.Status != http.StatusFound || out.Response.Headers["Location"][0] != "https://example.org/login" {
		t.Fatalf("redirect preview = %+v", out.Response)
	}
}
