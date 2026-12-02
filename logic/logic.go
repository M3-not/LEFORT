// Package logic models multi-step business flows from proxy traffic and tests
// them for step skipping, cross-step parameter tampering, forced browsing,
// negative/overflowed quantities and single-use token replay. Flows touching
// payment, privilege or account modification are tagged high priority.
package logic

import (
	"fmt"
	"sort"
	"strings"
)

// ATTACK techniques reported with logic findings.
const (
	ATTACKDataManip     = "T1565"
	ATTACKValidAccounts = "T1078"
)

// Record is one captured request in a flow.
type Record struct {
	Method string            `json:"method"`
	URL    string            `json:"url"`
	Status int               `json:"status"`
	Params map[string]string `json:"params,omitempty"`
	Tokens []string          `json:"tokens,omitempty"`
}

// Step is one modelled flow step.
type Step struct {
	Index  int      `json:"index"`
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Params []string `json:"params,omitempty"`
	Tokens []string `json:"tokens,omitempty"`
}

// Flow is a modelled multi-step sequence.
type Flow struct {
	Name         string `json:"name"`
	Steps        []Step `json:"steps"`
	HighPriority bool   `json:"high_priority"`
}

// Finding is one logic weakness.
type Finding struct {
	Check    string   `json:"check"`
	Severity string   `json:"severity"`
	Summary  string   `json:"summary"`
	Step     int      `json:"step,omitempty"`
	ATTACK   []string `json:"attack"`
}

var highPriorityWords = []string{"pay", "checkout", "order", "billing", "invoice", "coupon", "discount", "refund", "reset", "password", "otp", "mfa", "2fa", "upgrade", "role", "admin", "privilege", "account", "transfer", "withdraw", "balance"}

// Model groups records into flows by path prefix and orders them by capture
// order. Records are expected in capture order.
func Model(records []Record) []Flow {
	groups := map[string]*Flow{}
	var order []string
	for i, r := range records {
		path := normalizePath(r.URL)
		key := flowKey(path)
		f := groups[key]
		if f == nil {
			f = &Flow{Name: key}
			groups[key] = f
			order = append(order, key)
		}
		var params []string
		for p := range r.Params {
			params = append(params, p)
		}
		sort.Strings(params)
		f.Steps = append(f.Steps, Step{Index: i, Method: r.Method, Path: path, Params: params, Tokens: r.Tokens})
	}
	var out []Flow
	for _, k := range order {
		f := groups[k]
		f.HighPriority = Classify(*f)
		out = append(out, *f)
	}
	return out
}

// Classify reports whether a flow touches payment, privilege or account state.
func Classify(f Flow) bool {
	var b strings.Builder
	b.WriteString(f.Name)
	for _, s := range f.Steps {
		b.WriteString(" ")
		b.WriteString(s.Path)
		b.WriteString(" ")
		b.WriteString(strings.Join(s.Params, " "))
	}
	l := strings.ToLower(b.String())
	for _, w := range highPriorityWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// Test derives candidate checks for a modelled flow.
func Test(f Flow) []Finding {
	attack := []string{ATTACKDataManip, ATTACKValidAccounts}
	var out []Finding
	if len(f.Steps) >= 3 {
		out = append(out, Finding{Check: "step_skipping", Severity: "high", Summary: fmt.Sprintf("Flow %q has %d steps; try jumping from step 1 to the final step.", f.Name, len(f.Steps)), ATTACK: attack})
		out = append(out, Finding{Check: "forced_browsing", Severity: "medium", Summary: fmt.Sprintf("Later-stage endpoint %q may be reachable directly.", f.Steps[len(f.Steps)-1].Path), Step: f.Steps[len(f.Steps)-1].Index, ATTACK: attack})
	}
	for _, s := range f.Steps {
		for _, p := range s.Params {
			lp := strings.ToLower(p)
			if strings.Contains(lp, "qty") || strings.Contains(lp, "quantity") || strings.Contains(lp, "amount") || strings.Contains(lp, "price") || strings.Contains(lp, "discount") {
				out = append(out, Finding{Check: "negative_quantity", Severity: "high", Summary: fmt.Sprintf("Numeric business parameter %q on %s: test negative and integer-overflow values.", p, s.Path), Step: s.Index, ATTACK: attack})
			}
		}
		if len(s.Tokens) > 0 {
			out = append(out, Finding{Check: "token_replay", Severity: "medium", Summary: fmt.Sprintf("Single-use token on %s: replay it across steps.", s.Path), Step: s.Index, ATTACK: attack})
		}
	}
	if len(f.Steps) >= 2 {
		out = append(out, Finding{Check: "parameter_tampering", Severity: "high", Summary: fmt.Sprintf("Carry a value (discount, price, role) from %q into a later step.", f.Steps[0].Path), Step: f.Steps[1].Index, ATTACK: attack})
	}
	return out
}

func normalizePath(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			raw = rest[j:]
		} else {
			raw = "/"
		}
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	return raw
}

func flowKey(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) > 0 && parts[0] != "" {
		return parts[0]
	}
	return "root"
}
