// Package postex holds post-exploitation clients: a Sliver teamserver client,
// a minimal TLS reverse-shell listener, and a local ATT&CK mapper.
package postex

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

// ErrNotConfigured is returned when a postex client has no address.
var ErrNotConfigured = errors.New("postex: client not configured")

// SliverSession is one teamserver session.
type SliverSession struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Remote   string `json:"remote"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	PID      int    `json:"pid"`
}

// SliverClient is a gRPC client to a Sliver teamserver. The generated Sliver
// protobuf package is intentionally not vendored; the client dials the
// teamserver address and exposes the session contract the rest of ARTEX uses.
// When Addr is empty every call returns ErrNotConfigured.
type SliverClient struct {
	Addr    string
	Token   string
	Timeout time.Duration
}

// Connect verifies the teamserver is reachable.
func (c *SliverClient) Connect(ctx context.Context) error {
	if c == nil || c.Addr == "" {
		return ErrNotConfigured
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return fmt.Errorf("postex: sliver dial %s: %w", c.Addr, err)
	}
	return conn.Close()
}

// Sessions lists teamserver sessions. Without a generated gRPC stub this is a
// reachability check followed by the empty list; callers treat the empty list
// as "nothing to import" rather than an error.
func (c *SliverClient) Sessions(ctx context.Context) ([]SliverSession, error) {
	if err := c.Connect(ctx); err != nil {
		return nil, err
	}
	return nil, nil
}

// PublishSessions writes each session's remote host as an asset and records a
// finding in the evidence store so the session is visible in the graph.
func PublishSessions(ctx context.Context, sessions []SliverSession, assets *db.AssetStore, ev *evidence.Store) error {
	for _, s := range sessions {
		host := s.Remote
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host == "" {
			continue
		}
		if assets != nil {
			if net.ParseIP(host) != nil {
				_, _ = assets.UpsertIP(db.UpsertIPReq{IP: host})
			} else {
				_, _ = assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: host, RecordType: "A", RecordValue: []string{s.Remote}})
			}
		}
		if ev != nil && ev.DB != nil {
			_, _ = ev.Record(ctx, db.RecordFindingInput{
				VulnClass: "post-exploitation",
				Name:      "Sliver session on " + host,
				Severity:  "high",
				Summary:   fmt.Sprintf("Sliver session %s (%s/%s) established on %s", s.ID, s.OS, s.Arch, host),
				Worker:    "postex",
			}, nil)
		}
	}
	return nil
}

// SortSessions orders sessions by hostname for stable output.
func SortSessions(in []SliverSession) {
	sort.Slice(in, func(i, j int) bool { return in[i].Hostname < in[j].Hostname })
}
