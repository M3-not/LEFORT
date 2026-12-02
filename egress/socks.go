package egress

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// TorDefaultAddr is the local Tor SOCKS5 endpoint.
const TorDefaultAddr = "127.0.0.1:9050"

// ProxyConfig is the SOCKS5/Tor routing configuration. The zero value is
// disabled (direct connections).
type ProxyConfig struct {
	Mode             string // "" | "tor" | "socks5"
	Addr             string // host:port of the SOCKS5 endpoint
	ProxyDNS         bool   // resolve target hostnames through the proxy
	BootstrapTimeout time.Duration
}

// Enabled reports whether a proxy is configured.
func (c ProxyConfig) Enabled() bool { return c.Mode != "" && c.Addr != "" }

// ParseProxyConfig parses "tor", "socks5://host:port" or "" (direct).
func ParseProxyConfig(raw string) (ProxyConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ProxyConfig{}, nil
	}
	if strings.EqualFold(raw, "tor") {
		return ProxyConfig{Mode: "tor", Addr: TorDefaultAddr, ProxyDNS: true, BootstrapTimeout: 5 * time.Second}, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "socks5" {
		return ProxyConfig{}, fmt.Errorf("egress: proxy must be \"tor\" or socks5://host:port, got %q", raw)
	}
	if u.Host == "" {
		return ProxyConfig{}, fmt.Errorf("egress: socks5 proxy has no host")
	}
	addr := u.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "1080")
	}
	return ProxyConfig{Mode: "socks5", Addr: addr, ProxyDNS: true, BootstrapTimeout: 5 * time.Second}, nil
}

// ProxyConfigFromSettings builds a config from the settings the config package
// exposes: an explicit socks5 URL, a tor toggle, and the DNS-through-proxy flag.
func ProxyConfigFromSettings(socks5 string, tor, proxyDNS bool) (ProxyConfig, error) {
	var c ProxyConfig
	var err error
	switch {
	case tor:
		c, err = ParseProxyConfig("tor")
	case strings.TrimSpace(socks5) != "":
		c, err = ParseProxyConfig(strings.TrimSpace(socks5))
	default:
		return ProxyConfig{}, nil
	}
	if err != nil {
		return ProxyConfig{}, err
	}
	c.ProxyDNS = proxyDNS || c.ProxyDNS
	return c, nil
}

// Bootstrap verifies the SOCKS endpoint is reachable. It fails closed: a caller
// that cannot bootstrap must not fall back to a direct connection.
func (c ProxyConfig) Bootstrap(ctx context.Context) error {
	if !c.Enabled() {
		return nil
	}
	timeout := c.BootstrapTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dctx, "tcp", c.Addr)
	if err != nil {
		return fmt.Errorf("egress: SOCKS5 endpoint %s unreachable: %w", c.Addr, err)
	}
	_ = conn.Close()
	return nil
}

func (c ProxyConfig) dialer() (proxy.Dialer, error) {
	if !c.Enabled() {
		return nil, fmt.Errorf("egress: no SOCKS5 proxy configured")
	}
	return proxy.SOCKS5("tcp", c.Addr, nil, proxy.Direct)
}

// DialContext dials addr through the SOCKS5 endpoint. When ProxyDNS is set (the
// default for tor/socks5), the hostname is sent to the proxy unresolved, so DNS
// does not leak to the local resolver.
func (c ProxyConfig) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d, err := c.dialer()
	if err != nil {
		return nil, err
	}
	target := addr
	if !c.ProxyDNS {
		host, port, err := net.SplitHostPort(addr)
		if err == nil && net.ParseIP(host) == nil {
			ips, lerr := net.DefaultResolver.LookupHost(ctx, host)
			if lerr != nil || len(ips) == 0 {
				return nil, fmt.Errorf("egress: resolve %s: %w", host, lerr)
			}
			target = net.JoinHostPort(ips[0], port)
		}
	}
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := d.Dial(network, target)
		ch <- result{conn, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		return r.conn, r.err
	}
}

// Transport returns a clone of base whose dialer routes through the SOCKS5
// endpoint. The returned transport never falls back to a direct connection.
func (c ProxyConfig) Transport(base *http.Transport) *http.Transport {
	if base == nil {
		base = http.DefaultTransport.(*http.Transport)
	}
	tr := base.Clone()
	tr.Proxy = nil
	tr.DialContext = c.DialContext
	return tr
}

// NewSOCKS5Transport bootstraps the endpoint and returns the governed transport.
// A bootstrap failure is returned, never swallowed.
func NewSOCKS5Transport(ctx context.Context, base *http.Transport, c ProxyConfig, namespace string) (http.RoundTripper, error) {
	if !c.Enabled() {
		return Dynamic(namespace, base), nil
	}
	if err := c.Bootstrap(ctx); err != nil {
		return nil, err
	}
	return Dynamic(namespace, c.Transport(base)), nil
}
