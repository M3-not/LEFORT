// Package planner provides the autonomous attack-path scorer. After each
// discovery round it sends the discovered assets, findings with CVSS, confirmed
// ATT&CK techniques and unexplored surface to the LLM gateway, and persists a
// ranked live-plan artifact that idle workers can query to self-select their next
// task. Max LLM calls per round, a minimum confidence threshold and a manual-mode
// disable flag are configurable.
package planner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

// LLM is the gateway surface the scorer needs.
type LLM interface {
	Complete(ctx context.Context, system, prompt string) (string, error)
}

// Finding is one finding summary fed to the scorer.
type Finding struct {
	Asset    string   `json:"asset"`
	Name     string   `json:"name"`
	Severity string   `json:"severity"`
	CVSS     float64  `json:"cvss"`
	ATTACK   []string `json:"attack,omitempty"`
}

// Input is one scoring round.
type Input struct {
	Assets     []string  `json:"assets"`
	Findings   []Finding `json:"findings"`
	Techniques []string  `json:"techniques"`
	Unexplored []string  `json:"unexplored"`
}

// Path is one ranked attack path.
type Path struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Rationale      string   `json:"rationale"`
	Exploitability float64  `json:"exploitability"`
	Impact         float64  `json:"impact"`
	Reachability   float64  `json:"reachability"`
	Score          float64  `json:"score"`
	Confidence     float64  `json:"confidence"`
	NeedsReview    bool     `json:"needs_review"`
	ATTACK         []string `json:"attack,omitempty"`
}

// Scorer ranks paths via the LLM gateway.
type Scorer struct {
	LLM           LLM
	MaxCalls      int
	MinConfidence float64
	Disabled      bool

	mu    sync.Mutex
	calls int
}

// New builds a scorer. maxCalls <= 0 defaults to 3; minConfidence <= 0 defaults
// to 0.5.
func New(llm LLM, maxCalls int, minConfidence float64) *Scorer {
	if maxCalls <= 0 {
		maxCalls = 3
	}
	if minConfidence <= 0 {
		minConfidence = 0.5
	}
	return &Scorer{LLM: llm, MaxCalls: maxCalls, MinConfidence: minConfidence}
}

// ResetRound clears the per-round call counter.
func (s *Scorer) ResetRound() {
	s.mu.Lock()
	s.calls = 0
	s.mu.Unlock()
}

// Score computes exploitability × impact × reachability.
func Score(p Path) float64 {
	return clamp01(p.Exploitability) * clamp01(p.Impact) * clamp01(p.Reachability)
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

const systemPrompt = `You are an authorized penetration-testing planner. Rank the next attack paths by estimated exploitability × impact × reachability. ` +
	`Return ONLY a JSON array of objects with keys: title, rationale, exploitability (0-1), impact (0-1), reachability (0-1), confidence (0-1), attack (array of ATT&CK ids). ` +
	`Do not include paths that require actions outside the supplied scope.`

// Rank calls the LLM and returns the ranked, thresholded path list.
func (s *Scorer) Rank(ctx context.Context, in Input) ([]Path, error) {
	if s == nil || s.Disabled {
		return nil, nil
	}
	if s.LLM == nil {
		return nil, fmt.Errorf("planner: no LLM gateway configured")
	}
	s.mu.Lock()
	if s.calls >= s.MaxCalls {
		s.mu.Unlock()
		return nil, fmt.Errorf("planner: max LLM calls per round (%d) reached", s.MaxCalls)
	}
	s.calls++
	s.mu.Unlock()

	payload, _ := json.Marshal(in)
	out, err := s.LLM.Complete(ctx, systemPrompt, string(payload))
	if err != nil {
		return nil, fmt.Errorf("planner: llm: %w", err)
	}
	paths, err := parsePaths(out)
	if err != nil {
		return nil, err
	}
	for i := range paths {
		paths[i].Score = Score(paths[i])
		paths[i].NeedsReview = paths[i].Confidence < s.MinConfidence
		if paths[i].ID == "" {
			paths[i].ID = fmt.Sprintf("path-%d", i+1)
		}
	}
	sort.SliceStable(paths, func(i, j int) bool { return paths[i].Score > paths[j].Score })
	return paths, nil
}

func parsePaths(raw string) ([]Path, error) {
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "["); i >= 0 {
		if j := strings.LastIndex(raw, "]"); j > i {
			raw = raw[i : j+1]
		}
	}
	var paths []Path
	if err := json.Unmarshal([]byte(raw), &paths); err != nil {
		return nil, fmt.Errorf("planner: parse LLM paths: %w", err)
	}
	return paths, nil
}

// Persist writes the ranked plan artifact atomically.
func Persist(path string, paths []Path) error {
	b, err := json.MarshalIndent(paths, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads a persisted plan artifact.
func Load(path string) ([]Path, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Path
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// NextForWorker returns the highest-scoring path not yet claimed by worker.
func NextForWorker(paths []Path, claimed map[string]bool) (Path, bool) {
	for _, p := range paths {
		if p.NeedsReview || claimed[p.ID] {
			continue
		}
		return p, true
	}
	return Path{}, false
}
