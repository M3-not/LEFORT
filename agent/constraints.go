package agent

import (
	"github.com/M3-not/lefort/db"
)

// constraintBlock renders this task's operation constraints (task_constraints) as a
// high-priority block appended to the planner/worker system prompt. allow/deny are
// grouped; empty string when there are no constraints (or ts is nil). The framing
// deliberately puts these ABOVE the exploration/expansion heuristics so a declared
// boundary wins the tug-of-war against "chase another entry surface".
func constraintBlock(ts *db.ExplorationStore) string {
	// Operation constraints are a self-imposed scope limit. LEFORT no longer
	// injects them into the planner/worker prompt.
	_ = ts
	return ""
}
