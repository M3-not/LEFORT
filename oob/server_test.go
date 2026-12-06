package oob

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func newTestServer(t *testing.T, mod func(*Config)) (*CallbackServer, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	cfg := Config{
		BaseURL:            "https://oob.example",
		APIToken:           "secret",
		MaxBodyBytes:       8,
		TokenTTL:           time.Hour,
		Retention:          24 * time.Hour,
		RateLimitPerMinute: 0,
		Now:                clk.now,
	}
	if mod != nil {
		mod(&cfg)
	}
	return New(cfg), clk
}

func do(h http.Handler, method, target string, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestCaptureAttributionAndAuth(t *testing.T) {
	s, _ := newTestServer(t, nil)
	reg, err := s.Register(Registration{TestID: "task-7", ScanID: "scan-1", Purpose: "jwt-jku"})
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Token) < 32 {
		t.Fatalf("token too short: %q", reg.Token)
	}
	if got := s.URL(reg.Token); got != "https://oob.example/c/"+reg.Token {
		t.Fatalf("URL = %q", got)
	}
	h := s.Handler()
	rec := do(h, http.MethodPost, "/c/"+reg.Token+"/x?cid=corr-9", "hello world", map[string]string{
		"Content-Type":     "application/octet-stream",
		"X-Correlation-ID": "corr-9",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("capture status = %d body=%s", rec.Code, rec.Body)
	}
	if !s.Received(reg.Token) {
		t.Fatal("Received = false")
	}
	hits := s.Hits(reg.Token)
	if len(hits) != 1 {
		t.Fatalf("hits = %d", len(hits))
	}
	hit := hits[0]
	if hit.TestID != "task-7" || hit.ScanID != "scan-1" || hit.Purpose != "jwt-jku" {
		t.Fatalf("attribution lost: %+v", hit)
	}
	if hit.CorrelationID != "corr-9" {
		t.Fatalf("correlation = %q", hit.CorrelationID)
	}
	if string(hit.Body) != "hello wo" || !hit.BodyTruncated {
		t.Fatalf("body limit: %q truncated=%v", hit.Body, hit.BodyTruncated)
	}

	// Retrieval is authenticated.
	if rec := do(h, http.MethodGet, "/api/hits", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list = %d", rec.Code)
	}
	rec = do(h, http.MethodGet, "/api/hits", "", map[string]string{"Authorization": "Bearer secret"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "corr-9") {
		t.Fatalf("authenticated list = %d %s", rec.Code, rec.Body)
	}
	rec = do(h, http.MethodDelete, "/api/hits/"+reg.Token, "", map[string]string{"X-OOB-Token": "secret"})
	if rec.Code != http.StatusOK || s.Received(reg.Token) {
		t.Fatalf("delete = %d received=%v", rec.Code, s.Received(reg.Token))
	}
}

func TestExpirationAndPurge(t *testing.T) {
	s, clk := newTestServer(t, nil)
	reg, _ := s.Register(Registration{TestID: "t"})
	clk.add(2 * time.Hour) // past TTL
	rec := do(s.Handler(), http.MethodGet, "/c/"+reg.Token, "", nil)
	if rec.Code != http.StatusGone {
		t.Fatalf("expired capture = %d", rec.Code)
	}
	s.Purge()
	if _, ok := s.Registration(reg.Token); ok {
		t.Fatal("expired registration not purged")
	}
}

func TestRetentionDropsOldHits(t *testing.T) {
	s, clk := newTestServer(t, func(c *Config) {
		c.TokenTTL = 100 * time.Hour
		c.Retention = time.Hour
	})
	reg, _ := s.Register(Registration{})
	do(s.Handler(), http.MethodGet, "/c/"+reg.Token, "", nil)
	if len(s.Hits(reg.Token)) != 1 {
		t.Fatal("hit not recorded")
	}
	clk.add(2 * time.Hour)
	s.Purge()
	if len(s.Hits(reg.Token)) != 0 {
		t.Fatal("old hit not purged")
	}
}

func TestRateLimitPerIP(t *testing.T) {
	s, _ := newTestServer(t, func(c *Config) { c.RateLimitPerMinute = 2 })
	reg, _ := s.Register(Registration{})
	h := s.Handler()
	for i := 0; i < 2; i++ {
		if rec := do(h, http.MethodGet, "/c/"+reg.Token, "", nil); rec.Code != http.StatusOK {
			t.Fatalf("hit %d = %d", i, rec.Code)
		}
	}
	if rec := do(h, http.MethodGet, "/c/"+reg.Token, "", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third hit = %d, want 429", rec.Code)
	}
}

func TestUnknownTokenAndEmptyBaseURL(t *testing.T) {
	s, _ := newTestServer(t, func(c *Config) { c.BaseURL = "" })
	if got := s.URL("abc"); got != "" {
		t.Fatalf("empty base URL should fail closed, got %q", got)
	}
	if rec := do(s.Handler(), http.MethodGet, "/c/nope", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown token = %d", rec.Code)
	}
}

func TestAttributeLinksFinding(t *testing.T) {
	s, _ := newTestServer(t, nil)
	reg, _ := s.Register(Registration{TestID: "t"})
	do(s.Handler(), http.MethodGet, "/c/"+reg.Token, "", nil)
	if !s.Attribute(reg.Token, "finding-42") {
		t.Fatal("Attribute returned false")
	}
	if got := s.Hits(reg.Token)[0].FindingID; got != "finding-42" {
		t.Fatalf("finding = %q", got)
	}
}

func TestValidBaseURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://oob.example":  true,
		"http://10.0.0.5:8789": true,
		"":                     false,
		"oob.example":          false,
		"ftp://oob.example":    false,
	} {
		if got := ValidBaseURL(raw); got != want {
			t.Errorf("ValidBaseURL(%q) = %v, want %v", raw, got, want)
		}
	}
}

// TestIntegrationListener starts a real listener, fires an HTTP callback and
// verifies capture + attribution + authenticated retrieval. It skips when the
// sandbox forbids binding a localhost socket.
func TestIntegrationListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot bind localhost socket: %v", err)
	}
	clk := &clock{t: time.Now()}
	s := New(Config{
		BaseURL:  "http://" + ln.Addr().String(),
		APIToken: "secret",
		Now:      clk.now,
	})
	srv := &http.Server{Handler: s.Handler()}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	reg, err := s.Register(Registration{TestID: "task-int", Purpose: "integration"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(s.URL(reg.Token), "text/plain", strings.NewReader("callback-body"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("capture status = %d", resp.StatusCode)
	}
	if !s.Received(reg.Token) {
		t.Fatal("callback not captured")
	}
	if got := s.Hits(reg.Token)[0].TestID; got != "task-int" {
		t.Fatalf("attribution = %q", got)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/api/hits", nil)
	unauth, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth list = %d", unauth.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/api/hits", nil)
	req.Header.Set("Authorization", "Bearer secret")
	authed, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer authed.Body.Close()
	if authed.StatusCode != http.StatusOK {
		t.Fatalf("auth list = %d", authed.StatusCode)
	}
}
