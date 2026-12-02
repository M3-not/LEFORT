// Package chain builds the attack-path graph: assets, CVEs, ATT&CK techniques,
// credentials and findings, joined by exploits/enables/requires/leads_to edges.
// It answers "how do I get from this asset to domain-admin/root/exfil" and
// scores the path with CVSS base scores decayed per hop.
package chain

import (
	"container/heap"
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/cloud"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/memory"
	"github.com/Autumn-27/artex/postex"
)

// NodeKind is the type of a graph node.
type NodeKind string

const (
	KindAsset           NodeKind = "asset"
	KindCVE             NodeKind = "cve"
	KindATTACKTechnique NodeKind = "attack_technique"
	KindCredential      NodeKind = "credential"
	KindFinding         NodeKind = "finding"
)

// EdgeKind is the relation between two nodes.
type EdgeKind string

const (
	EdgeExploits EdgeKind = "exploits"
	EdgeEnables  EdgeKind = "enables"
	EdgeRequires EdgeKind = "requires"
	EdgeLeadsTo  EdgeKind = "leads_to"
)

// Node is one graph node.
type Node struct {
	ID    string            `json:"id"`
	Kind  NodeKind          `json:"kind"`
	Label string            `json:"label"`
	CVSS  float64           `json:"cvss,omitempty"`
	Meta  map[string]string `json:"meta,omitempty"`
}

// Edge is one directed relation.
type Edge struct {
	From   string   `json:"from"`
	To     string   `json:"to"`
	Kind   EdgeKind `json:"kind"`
	Weight float64  `json:"weight,omitempty"`
}

// Path is one attack path.
type Path struct {
	Nodes []string `json:"nodes"`
	Score float64  `json:"score"`
}

// Graph is a concurrency-safe directed graph.
type Graph struct {
	mu    sync.RWMutex
	nodes map[string]*Node
	edges []Edge
	adj   map[string][]Edge
}

// NewGraph builds an empty graph.
func NewGraph() *Graph {
	return &Graph{nodes: map[string]*Node{}, adj: map[string][]Edge{}}
}

// AddNode inserts or replaces a node.
func (g *Graph) AddNode(n Node) {
	if n.ID == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nodes[n.ID] = &n
}

// AddEdge inserts a directed edge.
func (g *Graph) AddEdge(e Edge) {
	if e.From == "" || e.To == "" {
		return
	}
	if e.Weight <= 0 {
		e.Weight = 1
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.edges = append(g.edges, e)
	g.adj[e.From] = append(g.adj[e.From], e)
}

// Nodes returns a snapshot.
func (g *Graph) Nodes() []Node {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Edges returns a snapshot.
func (g *Graph) Edges() []Edge {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return append([]Edge(nil), g.edges...)
}

// Builder assembles a graph from the evidence store, postex and cloud.
type Builder struct {
	G      *Graph
	Decay  float64
	Memory *memory.Store
}

// NewBuilder builds an empty builder.
func NewBuilder() *Builder {
	return &Builder{G: NewGraph(), Decay: 0.85}
}

// IngestEvidence adds the task's findings as finding nodes linked to their
// assets.
func (b *Builder) IngestEvidence(ctx context.Context, ev *evidence.Store, limit int) error {
	if b == nil || ev == nil || ev.DB == nil {
		return nil
	}
	if limit <= 0 {
		limit = 1000
	}
	findings, err := ev.DB.ListFindings(limit)
	if err != nil {
		return err
	}
	for _, f := range findings {
		id := fmt.Sprintf("finding:%d", f.ID)
		b.G.AddNode(Node{ID: id, Kind: KindFinding, Label: firstNonEmpty(f.Name, f.VulnClass), CVSS: severityCVSS(f.Severity),
			Meta: map[string]string{"severity": f.Severity, "summary": f.Summary}})
		for _, assetID := range f.AssetIDs {
			aid := fmt.Sprintf("asset:%d", assetID)
			b.G.AddNode(Node{ID: aid, Kind: KindAsset, Label: aid})
			b.G.AddEdge(Edge{From: aid, To: id, Kind: EdgeLeadsTo})
		}
	}
	return nil
}

// IngestAttackFindings adds postex.ATTACKMapper output.
func (b *Builder) IngestAttackFindings(target string, fs []postex.ATTACKFinding) {
	if b == nil {
		return
	}
	asset := "asset:" + target
	b.G.AddNode(Node{ID: asset, Kind: KindAsset, Label: target})
	for _, f := range fs {
		tid := "attack:" + f.TechniqueID
		b.G.AddNode(Node{ID: tid, Kind: KindATTACKTechnique, Label: f.Name, CVSS: severityCVSS(f.Severity),
			Meta: map[string]string{"technique": f.TechniqueID, "detail": f.Detail}})
		b.G.AddEdge(Edge{From: asset, To: tid, Kind: EdgeExploits})
	}
}

// IngestCloud adds cloud assets.
func (b *Builder) IngestCloud(assets []cloud.Asset) {
	if b == nil {
		return
	}
	for _, a := range assets {
		id := "cloud:" + a.Provider + ":" + a.Name
		b.G.AddNode(Node{ID: id, Kind: KindAsset, Label: a.Name, CVSS: severityCVSS(a.Severity),
			Meta: map[string]string{"provider": a.Provider, "type": a.Type, "detail": a.Detail}})
	}
}

// IngestCVEs adds CVE nodes linked to an asset.
func (b *Builder) IngestCVEs(asset string, cves []string) {
	if b == nil {
		return
	}
	aid := "asset:" + asset
	b.G.AddNode(Node{ID: aid, Kind: KindAsset, Label: asset})
	for _, cve := range cves {
		cid := "cve:" + strings.ToUpper(cve)
		b.G.AddNode(Node{ID: cid, Kind: KindCVE, Label: strings.ToUpper(cve)})
		b.G.AddEdge(Edge{From: aid, To: cid, Kind: EdgeExploits})
	}
}

// AddCredential adds a credential node that enables an asset.
func (b *Builder) AddCredential(target, user string) {
	if b == nil {
		return
	}
	cid := "credential:" + target + ":" + user
	b.G.AddNode(Node{ID: cid, Kind: KindCredential, Label: user + "@" + target})
	b.G.AddEdge(Edge{From: cid, To: "asset:" + target, Kind: EdgeEnables})
}

// FindAttackPaths runs Dijkstra from every asset node to the goal. An empty
// goal matches domain-admin, root shell or exfil nodes.
func (b *Builder) FindAttackPaths(from, goal string) []Path {
	if b == nil || b.G == nil {
		return nil
	}
	b.G.mu.RLock()
	defer b.G.mu.RUnlock()
	var starts []string
	if from != "" {
		starts = []string{from}
	} else {
		for id, n := range b.G.nodes {
			if n.Kind == KindAsset {
				starts = append(starts, id)
			}
		}
	}
	var goals []string
	for id, n := range b.G.nodes {
		if goal == "" {
			l := strings.ToLower(n.Label + " " + id)
			if strings.Contains(l, "domain-admin") || strings.Contains(l, "domain admin") || strings.Contains(l, "root") || strings.Contains(l, "exfil") {
				goals = append(goals, id)
			}
		} else if strings.EqualFold(id, goal) || strings.EqualFold(n.Label, goal) {
			goals = append(goals, id)
		}
	}
	var out []Path
	for _, s := range starts {
		for _, g := range goals {
			if s == g {
				continue
			}
			if nodes, ok := b.dijkstra(s, g); ok {
				out = append(out, Path{Nodes: nodes, Score: b.score(nodes)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

type pqItem struct {
	id   string
	dist float64
}
type pq []pqItem

func (p pq) Len() int           { return len(p) }
func (p pq) Less(i, j int) bool { return p[i].dist < p[j].dist }
func (p pq) Swap(i, j int)      { p[i], p[j] = p[j], p[i] }
func (p *pq) Push(x any)        { *p = append(*p, x.(pqItem)) }
func (p *pq) Pop() any          { old := *p; n := len(old); it := old[n-1]; *p = old[:n-1]; return it }

func (b *Builder) dijkstra(start, goal string) ([]string, bool) {
	dist := map[string]float64{start: 0}
	prev := map[string]string{}
	h := &pq{{id: start, dist: 0}}
	heap.Init(h)
	for h.Len() > 0 {
		it := heap.Pop(h).(pqItem)
		if it.id == goal {
			var path []string
			for at := goal; at != ""; at = prev[at] {
				path = append([]string{at}, path...)
			}
			return path, true
		}
		if it.dist > dist[it.id] {
			continue
		}
		for _, e := range b.G.adj[it.id] {
			nd := it.dist + e.Weight
			if d, ok := dist[e.To]; !ok || nd < d {
				dist[e.To] = nd
				prev[e.To] = it.id
				heap.Push(h, pqItem{id: e.To, dist: nd})
			}
		}
	}
	return nil, false
}

// score multiplies each node's CVSS fraction with decay per hop.
func (b *Builder) score(nodes []string) float64 {
	decay := b.Decay
	if decay <= 0 || decay > 1 {
		decay = 0.85
	}
	score := 1.0
	for i, id := range nodes {
		n := b.G.nodes[id]
		if n == nil {
			continue
		}
		if n.CVSS > 0 {
			score *= n.CVSS / 10
		}
		if i > 0 {
			score *= decay
		}
	}
	return round(score * 10)
}

// Markdown renders the attack-path block appended to the report.
func (b *Builder) Markdown() string {
	paths := b.FindAttackPaths("", "")
	var sb strings.Builder
	sb.WriteString("\n\n## Attack Paths\n\n")
	if len(paths) == 0 {
		sb.WriteString("No multi-hop attack path was assembled from the recorded findings.\n")
		return sb.String()
	}
	for i, p := range paths {
		fmt.Fprintf(&sb, "%d. **score %.1f** — %s\n", i+1, p.Score, strings.Join(p.Nodes, " → "))
	}
	return sb.String()
}

// RecordMemory writes the best path to target memory.
func (b *Builder) RecordMemory(target string) {
	if b == nil || b.Memory == nil || target == "" {
		return
	}
	paths := b.FindAttackPaths("", "")
	if len(paths) == 0 {
		return
	}
	_ = b.Memory.RecordAttackPath(target, strings.Join(paths[0].Nodes, " -> "))
}

func severityCVSS(sev string) float64 {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 9.5
	case "high":
		return 8.0
	case "medium":
		return 5.5
	case "low":
		return 3.0
	default:
		return 0
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func round(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}
