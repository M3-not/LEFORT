package egress

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestParseProxyConfig(t *testing.T) {
	cases := []struct {
		raw     string
		enabled bool
		mode    string
		addr    string
	}{
		{"", false, "", ""},
		{"tor", true, "tor", TorDefaultAddr},
		{"socks5://127.0.0.1:1080", true, "socks5", "127.0.0.1:1080"},
		{"socks5://proxy.test", true, "socks5", "proxy.test:1080"},
	}
	for _, c := range cases {
		got, err := ParseProxyConfig(c.raw)
		if err != nil {
			t.Errorf("ParseProxyConfig(%q) error = %v", c.raw, err)
			continue
		}
		if got.Enabled() != c.enabled || got.Mode != c.mode || got.Addr != c.addr {
			t.Errorf("ParseProxyConfig(%q) = %+v", c.raw, got)
		}
	}
	if _, err := ParseProxyConfig("http://proxy:8080"); err == nil {
		t.Fatal("expected error for non-socks5 scheme")
	}
}

func TestBootstrapFailsClosed(t *testing.T) {
	c := ProxyConfig{Mode: "socks5", Addr: "127.0.0.1:1", BootstrapTimeout: 200 * time.Millisecond}
	if err := c.Bootstrap(context.Background()); err == nil {
		t.Fatal("expected bootstrap failure for an unreachable endpoint")
	}
}

func TestTransportRoutesThroughSOCKS(t *testing.T) {
	c := ProxyConfig{Mode: "socks5", Addr: "127.0.0.1:1080", ProxyDNS: true}
	tr := c.Transport(&http.Transport{})
	if tr.DialContext == nil {
		t.Fatal("transport has no SOCKS dialer")
	}
	if tr.Proxy != nil {
		t.Fatal("transport must not use an HTTP proxy function")
	}
}

func TestProxyConfigFromSettings(t *testing.T) {
	c, err := ProxyConfigFromSettings("", true, false)
	if err != nil || c.Mode != "tor" || !c.ProxyDNS {
		t.Fatalf("tor settings = %+v, err %v", c, err)
	}
	c, err = ProxyConfigFromSettings("socks5://10.0.0.1:9050", false, false)
	if err != nil || c.Addr != "10.0.0.1:9050" {
		t.Fatalf("socks settings = %+v, err %v", c, err)
	}
}
