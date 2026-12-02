package osint

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intel"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
}

func TestShodanLookupParses(t *testing.T) {
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if !strings.Contains(r.URL.String(), "api.shodan.io") {
			t.Fatalf("unexpected URL %s", r.URL)
		}
		return jsonResponse(200, `{"matches":[{"ip_str":"203.0.113.10","port":443,"product":"nginx","data":"HTTP/1.1 200","hostnames":["www.example.test"],"timestamp":"2024-01-01T00:00:00"}]}`), nil
	})
	c := New(Config{ShodanKey: "key", HTTP: &http.Client{Transport: rt}})
	res, err := c.Lookup(context.Background(), Query{Domain: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 {
		t.Fatalf("got %d results, want 1", len(res))
	}
	if res[0].IP != "203.0.113.10" || res[0].Port != 443 || res[0].Service != "nginx" {
		t.Fatalf("unexpected result: %+v", res[0])
	}
}

func TestQuotaExhausted(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(429, ""), nil
	})
	c := New(Config{ShodanKey: "key", HTTP: &http.Client{Transport: rt}})
	_, err := c.Lookup(context.Background(), Query{IP: "203.0.113.10"})
	if !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("error = %v, want ErrQuotaExhausted", err)
	}
}

func TestNoProviderConfigured(t *testing.T) {
	c := New(Config{})
	if _, err := c.Lookup(context.Background(), Query{Domain: "example.test"}); err == nil {
		t.Fatal("expected error when no provider is configured")
	}
}

func TestCacheRoundTrip(t *testing.T) {
	cache, err := intel.OpenCache("")
	if err != nil {
		t.Fatal(err)
	}
	defer cache.Close()
	calls := 0
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return jsonResponse(200, `{"matches":[{"ip_str":"203.0.113.11","port":80}]}`), nil
	})
	c := New(Config{ShodanKey: "key", Cache: cache, HTTP: &http.Client{Transport: rt}})
	q := Query{IP: "203.0.113.11"}
	if _, err := c.Lookup(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Lookup(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("provider called %d times, want 1 (second from cache)", calls)
	}
}

func TestIsWeb(t *testing.T) {
	if !isWeb("https") || !isWeb("http-alt") {
		t.Fatal("expected web service detection")
	}
	if isWeb("ssh") {
		t.Fatal("ssh is not a web service")
	}
}
