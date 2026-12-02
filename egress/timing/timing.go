// Package timing is a standalone request-timing engine: configurable inter-request
// jitter (uniform, gaussian, exponential), per-host pacing with burst limits, a
// low-and-slow batch planner, and a decoy-traffic mixer. It is independent of the
// egress governor's off switch and never sends a request itself; callers wrap
// their target-bound sends with Wait.
package timing

import (
	"context"
	"math"
	"math/rand/v2"
	"strings"
	"sync"
	"time"
)

// Distribution is a jitter distribution.
type Distribution string

const (
	Uniform     Distribution = "uniform"
	Gaussian    Distribution = "gaussian"
	Exponential Distribution = "exponential"
)

// Config controls the engine. Zero values fall back to the defaults in New.
type Config struct {
	Distribution Distribution
	Min          time.Duration
	Max          time.Duration
	PerHostRPS   float64
	Burst        int
	LowAndSlow   bool
	Window       time.Duration
	BatchSize    int
	DecoyRate    float64
	DecoyPaths   []string
}

// DefaultDecoyPaths are benign static assets that blend with normal browsing.
func DefaultDecoyPaths() []string {
	return []string{"/favicon.ico", "/robots.txt", "/static/css/app.css", "/static/js/app.js", "/sitemap.xml"}
}

// Engine paces requests and generates jitter.
type Engine struct {
	cfg   Config
	mu    sync.Mutex
	rng   *rand.Rand
	hosts map[string]*hostState
}

type hostState struct {
	tokens float64
	last   time.Time
}

// New builds an engine, normalising the config.
func New(cfg Config) *Engine {
	if cfg.Min <= 0 {
		cfg.Min = 100 * time.Millisecond
	}
	if cfg.Max < cfg.Min {
		cfg.Max = cfg.Min
	}
	switch cfg.Distribution {
	case Uniform, Gaussian, Exponential:
	default:
		cfg.Distribution = Uniform
	}
	if cfg.PerHostRPS <= 0 {
		cfg.PerHostRPS = 2
	}
	if cfg.Burst <= 0 {
		cfg.Burst = 4
	}
	if cfg.Window <= 0 {
		cfg.Window = 2 * time.Hour
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 20
	}
	if cfg.DecoyRate < 0 {
		cfg.DecoyRate = 0
	}
	if cfg.DecoyRate > 1 {
		cfg.DecoyRate = 1
	}
	if len(cfg.DecoyPaths) == 0 {
		cfg.DecoyPaths = DefaultDecoyPaths()
	}
	return &Engine{cfg: cfg, rng: rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())), hosts: map[string]*hostState{}}
}

// Config returns the normalised configuration.
func (e *Engine) Config() Config { return e.cfg }

// NextDelay returns one jitter delay in [Min, Max].
func (e *Engine) NextDelay() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.delayLocked()
}

func (e *Engine) delayLocked() time.Duration {
	lo := float64(e.cfg.Min)
	hi := float64(e.cfg.Max)
	if hi <= lo {
		return e.cfg.Min
	}
	var v float64
	switch e.cfg.Distribution {
	case Gaussian:
		mean := (lo + hi) / 2
		std := (hi - lo) / 6 // ~99.7% of samples inside [lo, hi]
		v = e.rng.NormFloat64()*std + mean
	case Exponential:
		// Mean at the midpoint; clamp to the configured window.
		mean := (lo + hi) / 2
		v = e.rng.ExpFloat64() * mean
	default:
		v = lo + e.rng.Float64()*(hi-lo)
	}
	if v < lo {
		v = lo
	}
	if v > hi {
		v = hi
	}
	return time.Duration(v)
}

// Wait blocks for the per-host token plus one jitter delay. It is context-aware.
func (e *Engine) Wait(ctx context.Context, host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	e.mu.Lock()
	h := e.hosts[host]
	if h == nil {
		h = &hostState{tokens: float64(e.cfg.Burst), last: time.Now()}
		e.hosts[host] = h
	}
	now := time.Now()
	elapsed := now.Sub(h.last).Seconds()
	h.last = now
	h.tokens = math.Min(float64(e.cfg.Burst), h.tokens+elapsed*e.cfg.PerHostRPS)
	var wait time.Duration
	if h.tokens < 1 {
		wait = time.Duration((1 - h.tokens) / e.cfg.PerHostRPS * float64(time.Second))
		h.tokens = 0
	} else {
		h.tokens--
	}
	jitter := e.delayLocked()
	e.mu.Unlock()
	return sleep(ctx, wait+jitter)
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Batch is one low-and-slow batch: its offset into the window and its size.
type Batch struct {
	Index  int           `json:"index"`
	Offset time.Duration `json:"offset"`
	Size   int           `json:"size"`
}

// PlanBatches spreads total requests over Window in BatchSize chunks.
func (e *Engine) PlanBatches(total int) []Batch {
	if total <= 0 {
		return nil
	}
	var out []Batch
	n := 0
	for i := 0; n < total; i++ {
		size := e.cfg.BatchSize
		if total-n < size {
			size = total - n
		}
		offset := time.Duration(0)
		if batches := (total + e.cfg.BatchSize - 1) / e.cfg.BatchSize; batches > 1 {
			offset = time.Duration(int64(e.cfg.Window) * int64(i) / int64(batches))
		}
		out = append(out, Batch{Index: i, Offset: offset, Size: size})
		n += size
	}
	return out
}

// SleepUntil blocks until the batch offset has elapsed (used with PlanBatches).
func (e *Engine) SleepUntil(ctx context.Context, start time.Time, b Batch) error {
	return sleep(ctx, time.Until(start.Add(b.Offset)))
}

// ShouldDecoy reports whether the next request should be a decoy.
func (e *Engine) ShouldDecoy() bool {
	if e.cfg.DecoyRate <= 0 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rng.Float64() < e.cfg.DecoyRate
}

// DecoyPath returns a configured benign path.
func (e *Engine) DecoyPath() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.cfg.DecoyPaths) == 0 {
		return "/"
	}
	return e.cfg.DecoyPaths[e.rng.IntN(len(e.cfg.DecoyPaths))]
}
