package report

import (
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/dedup"
)

// DeduplicateFindings collapses a batch of stored findings with the
// deduplication engine, keeping the highest-severity representative of each
// cluster. Exporters call it before rendering so renames and rehosts do not
// create duplicate report entries. Input order is preserved.
func DeduplicateFindings(fs []*db.DBFinding, opts dedup.Options) []*db.DBFinding {
	if len(fs) < 2 {
		return fs
	}
	byID := make(map[int64]*db.DBFinding, len(fs))
	inputs := make([]dedup.Finding, 0, len(fs))
	for _, f := range fs {
		if f == nil {
			continue
		}
		byID[f.ID] = f
		inputs = append(inputs, dedup.FromDBFinding(f))
	}
	keep := make(map[int64]struct{}, len(inputs))
	for _, g := range dedup.Cluster(inputs, opts) {
		if g.Keep.ID != 0 {
			keep[g.Keep.ID] = struct{}{}
		}
	}
	out := make([]*db.DBFinding, 0, len(keep))
	for _, f := range fs {
		if f == nil {
			continue
		}
		if _, ok := keep[f.ID]; ok {
			out = append(out, f)
		}
	}
	return out
}
