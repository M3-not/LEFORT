package chain

import "testing"

func TestFindAttackPathsScoresAndOrders(t *testing.T) {
	b := NewBuilder()
	b.G.AddNode(Node{ID: "asset:web", Kind: KindAsset, Label: "web"})
	b.G.AddNode(Node{ID: "cve:CVE-2021-44228", Kind: KindCVE, Label: "CVE-2021-44228", CVSS: 10})
	b.G.AddNode(Node{ID: "asset:root", Kind: KindAsset, Label: "root shell", CVSS: 9})
	b.G.AddEdge(Edge{From: "asset:web", To: "cve:CVE-2021-44228", Kind: EdgeExploits})
	b.G.AddEdge(Edge{From: "cve:CVE-2021-44228", To: "asset:root", Kind: EdgeLeadsTo})
	paths := b.FindAttackPaths("asset:web", "asset:root")
	if len(paths) != 1 {
		t.Fatalf("paths = %+v", paths)
	}
	if paths[0].Score <= 0 || len(paths[0].Nodes) != 3 {
		t.Fatalf("unexpected path: %+v", paths[0])
	}
	if md := b.Markdown(); md == "" {
		t.Fatal("empty markdown")
	}
}
