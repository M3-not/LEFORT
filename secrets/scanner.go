package secrets

import (
	"math"
	"regexp"
	"strings"
)

// Match is one leaked credential. Value holds the full secret and must never be
// written to a report; RedactedPreview is what reports render.
type Match struct {
	RuleID          string  `json:"rule_id"`
	Description     string  `json:"description"`
	Severity        string  `json:"severity"`
	SourceURL       string  `json:"source_url"`
	Location        string  `json:"location"`
	RedactedPreview string  `json:"redacted_preview"`
	Value           string  `json:"-"`
	Entropy         float64 `json:"entropy"`
}

type compiledRule struct {
	Rule
	re *regexp.Regexp
}

// Scanner applies the rule set to text.
type Scanner struct {
	rules        []compiledRule
	suppressions []string
	minEntropy   float64
}

// New builds a scanner. minEntropy is a global floor applied in addition to each
// rule's own threshold (0 keeps the rule thresholds only).
func New(rules []Rule, suppressions []string, minEntropy float64) *Scanner {
	s := &Scanner{suppressions: suppressions, minEntropy: minEntropy}
	for _, r := range rules {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			continue // ParseRules validates; a bad programmatic rule is skipped
		}
		s.rules = append(s.rules, compiledRule{Rule: r, re: re})
	}
	return s
}

// ScanText scans one body or header block. location is a short label such as
// "body", "header" or "url".
func (s *Scanner) ScanText(sourceURL, location, text string) []Match {
	if s == nil || text == "" {
		return nil
	}
	seen := map[string]struct{}{}
	var out []Match
	for _, r := range s.rules {
		for _, sub := range r.re.FindAllStringSubmatch(text, -1) {
			value := ""
			if r.Group > 0 && r.Group < len(sub) {
				value = sub[r.Group]
			} else if len(sub) > 0 {
				value = sub[0]
			}
			value = strings.TrimSpace(value)
			if value == "" || s.suppressed(value) {
				continue
			}
			ent := ShannonEntropy(value)
			if r.Entropy > 0 && ent < r.Entropy {
				continue
			}
			if s.minEntropy > 0 && ent < s.minEntropy {
				continue
			}
			key := r.ID + "\x00" + value
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, Match{
				RuleID:          r.ID,
				Description:     r.Description,
				Severity:        normalizeSeverity(r.Severity),
				SourceURL:       sourceURL,
				Location:        location,
				RedactedPreview: Redact(value),
				Value:           value,
				Entropy:         ent,
			})
		}
	}
	return out
}

func (s *Scanner) suppressed(value string) bool {
	for _, sup := range s.suppressions {
		sup = strings.TrimSpace(sup)
		if sup == "" {
			continue
		}
		if strings.EqualFold(value, sup) || (len(sup) >= 8 && strings.Contains(value, sup)) {
			return true
		}
	}
	return false
}

// ShannonEntropy returns the per-character Shannon entropy of s in bits.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]int{}
	total := 0
	for _, r := range s {
		freq[r]++
		total++
	}
	var h float64
	for _, n := range freq {
		p := float64(n) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

// Redact returns a preview that keeps a short prefix and suffix so an operator
// can recognize the value without exposing it.
func Redact(v string) string {
	v = strings.TrimSpace(v)
	if len(v) <= 8 {
		return "********"
	}
	stars := len(v) - 6
	if stars > 24 {
		stars = 24
	}
	return v[:4] + strings.Repeat("*", stars) + v[len(v)-2:]
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(s))
	}
	return "medium"
}
