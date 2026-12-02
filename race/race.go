// Package race builds concurrent request bursts and detects TOCTOU signals:
// inconsistent state, duplicate resource creation, counter/balance anomalies,
// partial writes and divergent responses. It implements last-byte-sync: every
// request is fully sent except its final byte, then the final bytes are released
// simultaneously to maximise server-side concurrency.
package race

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ATTACK techniques reported with race findings.
const (
	ATTACKExploitPublic = "T1190"
	ATTACKDataManip     = "T1565"
)

// Config controls a burst.
type Config struct {
	Concurrency int
	Timeout     time.Duration
}

// NormalizeConcurrency clamps concurrency to the supported 2-50 range.
func NormalizeConcurrency(n int) int {
	if n < 2 {
		return 2
	}
	if n > 50 {
		return 50
	}
	return n
}

// Barrier synchronises the release of the final bytes.
type Barrier struct {
	ch   chan struct{}
	once sync.Once
}

// NewBarrier builds a closed gate.
func NewBarrier() *Barrier { return &Barrier{ch: make(chan struct{})} }

// Release opens the gate for every waiter.
func (b *Barrier) Release() { b.once.Do(func() { close(b.ch) }) }

// Wait blocks until Release or ctx ends.
func (b *Barrier) Wait(ctx context.Context) error {
	select {
	case <-b.ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type gatedBody struct {
	head    []byte
	last    byte
	barrier *Barrier
	stage   int
}

func (g *gatedBody) Read(p []byte) (int, error) {
	switch g.stage {
	case 0:
		g.stage = 1
		if len(g.head) == 0 {
			return 0, nil
		}
		n := copy(p, g.head)
		g.head = g.head[n:]
		return n, nil
	case 1:
		g.stage = 2
		if err := g.barrier.Wait(context.Background()); err != nil {
			return 0, err
		}
		p[0] = g.last
		return 1, nil
	default:
		return 0, io.EOF
	}
}

func (g *gatedBody) Close() error { return nil }

// Burst is a set of requests sharing one release barrier.
type Burst struct {
	Requests    []*http.Request
	Barrier     *Barrier
	Concurrency int
}

// BuildBurst constructs n requests whose bodies withhold the final byte until
// Release. A body shorter than two bytes is padded so there is always a final
// byte to synchronise.
func BuildBurst(method, rawURL string, headers http.Header, body []byte, concurrency int) (*Burst, error) {
	n := NormalizeConcurrency(concurrency)
	if strings.TrimSpace(rawURL) == "" {
		return nil, fmt.Errorf("race: empty URL")
	}
	if len(body) < 2 {
		body = append(body, 'x')
	}
	b := NewBarrier()
	reqs := make([]*http.Request, 0, n)
	for i := 0; i < n; i++ {
		req, err := http.NewRequest(method, rawURL, &gatedBody{head: body[:len(body)-1], last: body[len(body)-1], barrier: b})
		if err != nil {
			return nil, err
		}
		for k, vs := range headers {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		req.ContentLength = int64(len(body))
		reqs = append(reqs, req)
	}
	return &Burst{Requests: reqs, Barrier: b, Concurrency: n}, nil
}

// Response is one burst response.
type Response struct {
	Status   int           `json:"status"`
	Body     string        `json:"body,omitempty"`
	Duration time.Duration `json:"duration"`
}

// Signal is one detected TOCTOU indicator.
type Signal struct {
	Kind         string   `json:"kind"`
	Detail       string   `json:"detail"`
	Reproducible bool     `json:"reproducible"`
	ATTACK       []string `json:"attack"`
}

// Detect analyses a burst's responses for concurrency anomalies.
func Detect(responses []Response) []Signal {
	if len(responses) < 2 {
		return nil
	}
	attack := []string{ATTACKExploitPublic, ATTACKDataManip}
	var out []Signal
	statuses := map[int]int{}
	bodies := map[string]int{}
	created := 0
	serverErr := 0
	for _, r := range responses {
		statuses[r.Status]++
		bodies[normalizeBody(r.Body)]++
		if r.Status == http.StatusCreated {
			created++
		}
		if r.Status >= 500 {
			serverErr++
		}
	}
	if len(statuses) > 1 {
		out = append(out, Signal{Kind: "inconsistent_state", Detail: fmt.Sprintf("%d distinct status codes in one burst", len(statuses)), Reproducible: true, ATTACK: attack})
	}
	if created > 1 {
		out = append(out, Signal{Kind: "duplicate_creation", Detail: fmt.Sprintf("%d concurrent 201 responses", created), Reproducible: true, ATTACK: attack})
	}
	if serverErr > 0 && serverErr < len(responses) {
		out = append(out, Signal{Kind: "partial_write", Detail: fmt.Sprintf("%d/%d responses failed with 5xx", serverErr, len(responses)), Reproducible: true, ATTACK: attack})
	}
	if len(bodies) > 1 {
		out = append(out, Signal{Kind: "divergent_content", Detail: fmt.Sprintf("%d distinct response bodies", len(bodies)), Reproducible: false, ATTACK: attack})
	}
	if v, ok := counterAnomaly(responses); ok {
		out = append(out, Signal{Kind: "counter_anomaly", Detail: v, Reproducible: true, ATTACK: attack})
	}
	return out
}

func normalizeBody(s string) string { return strings.TrimSpace(s) }

func counterAnomaly(responses []Response) (string, bool) {
	var nums []int
	for _, r := range responses {
		for _, f := range strings.Fields(r.Body) {
			if n, err := strconv.Atoi(strings.Trim(f, `",:`)); err == nil {
				nums = append(nums, n)
			}
		}
	}
	seen := map[int]bool{}
	for _, n := range nums {
		seen[n] = true
	}
	if len(seen) > 1 && len(nums) >= len(responses) {
		return fmt.Sprintf("%d distinct numeric values across concurrent responses", len(seen)), true
	}
	return "", false
}
