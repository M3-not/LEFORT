// Package coord coordinates a pool of workers: a thread-safe asset queue the
// planner pushes into, a result bus that merges and deduplicates findings into
// the shared evidence store, and a progress board exposed at /coord/status.
package coord

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

// Asset is one queued unit of work.
type Asset struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"`
	Value  string    `json:"value"`
	Status string    `json:"status"`
	At     time.Time `json:"at"`
}

// AssetQueue is a deduplicating FIFO queue. Workers claim an asset; a claimed
// asset is never handed out twice.
type AssetQueue struct {
	mu      sync.Mutex
	items   []Asset
	seen    map[string]bool
	claimed map[string]bool
	cond    *sync.Cond
}

// NewAssetQueue builds an empty queue.
func NewAssetQueue() *AssetQueue {
	q := &AssetQueue{seen: map[string]bool{}, claimed: map[string]bool{}}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// Push enqueues an asset unless its ID was already seen.
func (q *AssetQueue) Push(a Asset) bool {
	if q == nil || a.ID == "" {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.seen[a.ID] {
		return false
	}
	q.seen[a.ID] = true
	a.Status = "queued"
	a.At = time.Now().UTC()
	q.items = append(q.items, a)
	q.cond.Signal()
	return true
}

// Pop blocks until an asset is available or ctx ends.
func (q *AssetQueue) Pop(ctx context.Context) (Asset, bool) {
	if q == nil {
		return Asset{}, false
	}
	stop := context.AfterFunc(ctx, func() {
		q.mu.Lock()
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer stop()
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 {
		if ctx.Err() != nil {
			return Asset{}, false
		}
		q.cond.Wait()
	}
	a := q.items[0]
	q.items = q.items[1:]
	q.claimed[a.ID] = true
	a.Status = "claimed"
	return a, true
}

// Len returns the number of queued (unclaimed) assets.
func (q *AssetQueue) Len() int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// Finding is one result published by a worker.
type Finding struct {
	Key      string  `json:"key"`
	Name     string  `json:"name"`
	Severity string  `json:"severity"`
	Summary  string  `json:"summary"`
	Target   string  `json:"target"`
	Score    float64 `json:"score,omitempty"`
}

// ResultBus merges worker findings and writes new ones to the evidence store.
type ResultBus struct {
	mu     sync.Mutex
	seen   map[string]bool
	merged []Finding
	store  *evidence.Store
	board  *ProgressBoard
	writes int
}

// NewResultBus builds a bus over store (may be nil) and board (may be nil).
func NewResultBus(store *evidence.Store, board *ProgressBoard) *ResultBus {
	return &ResultBus{seen: map[string]bool{}, store: store, board: board}
}

// Publish merges one finding. It returns false for a duplicate.
func (b *ResultBus) Publish(ctx context.Context, f Finding) bool {
	if b == nil {
		return false
	}
	if f.Key == "" {
		f.Key = f.Target + "|" + f.Name
	}
	b.mu.Lock()
	if b.seen[f.Key] {
		b.mu.Unlock()
		return false
	}
	b.seen[f.Key] = true
	b.merged = append(b.merged, f)
	b.writes++
	b.mu.Unlock()
	if b.board != nil {
		b.board.Set(f.Target, "finding")
	}
	if b.store != nil && b.store.DB != nil {
		_, _ = b.store.Record(ctx, db.RecordFindingInput{
			VulnClass: "coord",
			Name:      f.Name,
			Severity:  f.Severity,
			Summary:   f.Summary,
			Worker:    "coord",
		}, nil)
	}
	return true
}

// Findings returns the merged findings.
func (b *ResultBus) Findings() []Finding {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Finding(nil), b.merged...)
}

// ProgressBoard maps asset → status.
type ProgressBoard struct {
	mu    sync.Mutex
	state map[string]string
}

// NewProgressBoard builds an empty board.
func NewProgressBoard() *ProgressBoard {
	return &ProgressBoard{state: map[string]string{}}
}

// Set updates one asset's status.
func (p *ProgressBoard) Set(asset, status string) {
	if p == nil || asset == "" {
		return
	}
	p.mu.Lock()
	p.state[asset] = status
	p.mu.Unlock()
}

// Snapshot returns a sorted copy.
func (p *ProgressBoard) Snapshot() map[string]string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]string, len(p.state))
	for k, v := range p.state {
		out[k] = v
	}
	return out
}

// WorkerFunc processes one asset and publishes findings.
type WorkerFunc func(ctx context.Context, a Asset, bus *ResultBus) error

// AgentPool runs N workers, each with its own session name and memory handle.
type AgentPool struct {
	Workers int
	Queue   *AssetQueue
	Bus     *ResultBus
	Run     WorkerFunc
}

// Start launches the pool and blocks until ctx ends or the queue is drained and
// no work remains.
func (p *AgentPool) Start(ctx context.Context) {
	if p == nil || p.Queue == nil {
		return
	}
	n := p.Workers
	if n <= 0 {
		n = 4
	}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for {
				a, ok := p.Queue.Pop(ctx)
				if !ok {
					return
				}
				if p.Run != nil {
					_ = p.Run(ctx, a, p.Bus)
				}
			}
		}(i)
	}
	wg.Wait()
}

// Coordinator bundles the queue, bus and board.
type Coordinator struct {
	Queue *AssetQueue
	Bus   *ResultBus
	Board *ProgressBoard
	Pool  *AgentPool
}

// New builds a coordinator over store.
func New(store *evidence.Store, workers int) *Coordinator {
	board := NewProgressBoard()
	bus := NewResultBus(store, board)
	q := NewAssetQueue()
	return &Coordinator{
		Queue: q, Bus: bus, Board: board,
		Pool: &AgentPool{Workers: workers, Queue: q, Bus: bus},
	}
}

// PushAsset queues an asset and updates the board.
func (c *Coordinator) PushAsset(a Asset) bool {
	if c == nil {
		return false
	}
	ok := c.Queue.Push(a)
	if ok {
		c.Board.Set(a.ID, "queued")
	}
	return ok
}

// Status is the /coord/status payload.
func (c *Coordinator) Status() map[string]any {
	if c == nil {
		return map[string]any{"enabled": false}
	}
	assets := c.Board.Snapshot()
	keys := make([]string, 0, len(assets))
	for k := range assets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return map[string]any{
		"enabled":  true,
		"queued":   c.Queue.Len(),
		"findings": len(c.Bus.Findings()),
		"assets":   assets,
		"order":    keys,
	}
}

// String renders a compact status for logs.
func (c *Coordinator) String() string {
	if c == nil {
		return "coord: disabled"
	}
	return fmt.Sprintf("coord: queued=%d findings=%d", c.Queue.Len(), len(c.Bus.Findings()))
}
