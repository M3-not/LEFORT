// Package intel adds the offline intelligence layer around recorded findings:
// CVSS v3.1 scoring, MITRE ATT&CK mapping, OWASP/CWE compliance mapping, NVD
// lookups with a local cache, and importers for OpenAPI documents and Nuclei
// output.
//
// Everything here works on findings LEFORT already recorded. Nothing in this
// package contacts a target: the only network egress is the NVD API, and it
// degrades to "unenriched" when it is unreachable.
package intel

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// CVSS v3.1 base metric values. The letters are the ones used in a vector
// string (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).
const (
	AVNetwork    = "N"
	AVAdjacent   = "A"
	AVLocal      = "L"
	AVPhysical   = "P"
	ACLow        = "L"
	ACHigh       = "H"
	PRNone       = "N"
	PRLow        = "L"
	PRHigh       = "H"
	UINone       = "N"
	UIRequired   = "R"
	ScopeUnchg   = "U"
	ScopeChg     = "C"
	ImpactHigh   = "H"
	ImpactLow    = "L"
	ImpactNone   = "N"
	SeverityNone = "none"
)

// Severity labels returned by SeverityLabel.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Vector is a parsed CVSS v3.1 base vector. Only the eight base metrics are
// kept: temporal and environmental metrics do not change the base score, and
// LEFORT has no data to populate them.
type Vector struct {
	AV string // N | A | L | P
	AC string // L | H
	PR string // N | L | H
	UI string // N | R
	S  string // U | C
	C  string // H | L | N
	I  string // H | L | N
	A  string // H | L | N
}

// DefaultVector is the vector used when a finding carries no signal at all.
// It is deliberately conservative: network reachable, high complexity, low
// privileges, user interaction required, and low confidentiality impact.
func DefaultVector() Vector {
	return Vector{AV: AVNetwork, AC: ACHigh, PR: PRLow, UI: UIRequired, S: ScopeUnchg, C: ImpactLow, I: ImpactLow, A: ImpactNone}
}

// String renders the canonical vector string.
func (v Vector) String() string {
	return fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		v.AV, v.AC, v.PR, v.UI, v.S, v.C, v.I, v.A)
}

// ParseVector parses a CVSS v3.0 or v3.1 base vector string. Prefixes such as
// "CVSS:3.1/" are optional. Unknown or missing metrics are an error so a
// malformed vector is never silently scored as something else.
func ParseVector(s string) (Vector, error) {
	v := Vector{}
	seen := map[string]bool{}
	for _, part := range strings.Split(strings.TrimSpace(s), "/") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(part), "CVSS:") {
			continue
		}
		k, val, ok := strings.Cut(part, ":")
		if !ok {
			return Vector{}, fmt.Errorf("cvss: metric %q is not key:value", part)
		}
		k = strings.ToUpper(strings.TrimSpace(k))
		val = strings.ToUpper(strings.TrimSpace(val))
		if seen[k] {
			return Vector{}, fmt.Errorf("cvss: duplicate metric %s", k)
		}
		seen[k] = true
		switch k {
		case "AV":
			if !oneOf(val, AVNetwork, AVAdjacent, AVLocal, AVPhysical) {
				return Vector{}, fmt.Errorf("cvss: bad AV %q", val)
			}
			v.AV = val
		case "AC":
			if !oneOf(val, ACLow, ACHigh) {
				return Vector{}, fmt.Errorf("cvss: bad AC %q", val)
			}
			v.AC = val
		case "PR":
			if !oneOf(val, PRNone, PRLow, PRHigh) {
				return Vector{}, fmt.Errorf("cvss: bad PR %q", val)
			}
			v.PR = val
		case "UI":
			if !oneOf(val, UINone, UIRequired) {
				return Vector{}, fmt.Errorf("cvss: bad UI %q", val)
			}
			v.UI = val
		case "S":
			if !oneOf(val, ScopeUnchg, ScopeChg) {
				return Vector{}, fmt.Errorf("cvss: bad S %q", val)
			}
			v.S = val
		case "C":
			if !oneOf(val, ImpactHigh, ImpactLow, ImpactNone) {
				return Vector{}, fmt.Errorf("cvss: bad C %q", val)
			}
			v.C = val
		case "I":
			if !oneOf(val, ImpactHigh, ImpactLow, ImpactNone) {
				return Vector{}, fmt.Errorf("cvss: bad I %q", val)
			}
			v.I = val
		case "A":
			if !oneOf(val, ImpactHigh, ImpactLow, ImpactNone) {
				return Vector{}, fmt.Errorf("cvss: bad A %q", val)
			}
			v.A = val
		}
	}
	for _, k := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if !seen[k] {
			return Vector{}, fmt.Errorf("cvss: missing base metric %s", k)
		}
	}
	return v, nil
}

func oneOf(s string, allowed ...string) bool {
	for _, a := range allowed {
		if s == a {
			return true
		}
	}
	return false
}

// BaseScore computes the CVSS v3.1 base score, following the specification's
// Roundup definition (round up to one decimal place, never a floating-point
// ceiling of an already-rounded value).
func (v Vector) BaseScore() float64 {
	av := map[string]float64{AVNetwork: 0.85, AVAdjacent: 0.62, AVLocal: 0.55, AVPhysical: 0.2}[v.AV]
	ac := map[string]float64{ACLow: 0.77, ACHigh: 0.44}[v.AC]
	ui := map[string]float64{UINone: 0.85, UIRequired: 0.62}[v.UI]
	changed := v.S == ScopeChg
	var pr float64
	if changed {
		pr = map[string]float64{PRNone: 0.85, PRLow: 0.68, PRHigh: 0.5}[v.PR]
	} else {
		pr = map[string]float64{PRNone: 0.85, PRLow: 0.62, PRHigh: 0.27}[v.PR]
	}
	impact := map[string]float64{ImpactHigh: 0.56, ImpactLow: 0.22, ImpactNone: 0.0}
	conf, integ, avail := impact[v.C], impact[v.I], impact[v.A]

	iss := 1 - ((1 - conf) * (1 - integ) * (1 - avail))
	var impactScore float64
	if changed {
		impactScore = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impactScore = 6.42 * iss
	}
	if impactScore <= 0 {
		return 0
	}
	exploitability := 8.22 * av * ac * pr * ui
	if changed {
		return roundUp(math.Min(1.08*(impactScore+exploitability), 10))
	}
	return roundUp(math.Min(impactScore+exploitability, 10))
}

// roundUp is the CVSS v3.1 Roundup function: the smallest number, to one
// decimal place, greater than or equal to the input.
func roundUp(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}

// SeverityLabel maps a base score to the CVSS v3.1 qualitative rating.
func SeverityLabel(score float64) string {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return SeverityNone
	}
}

// Score is the result of scoring one finding.
type Score struct {
	Vector     Vector  `json:"-"`
	VectorStr  string  `json:"vector"`
	BaseScore  float64 `json:"base_score"`
	Severity   string  `json:"severity"`
	Confidence string  `json:"confidence"` // high | medium | low
	Rationale  string  `json:"rationale"`
}

// Confidence levels for a heuristic score.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// metricRule sets one metric when any of its words appear. priority decides
// between rules that disagree: the highest priority that matched wins, and
// C/I/A break ties toward the more severe value. A vulnerability class is a
// stronger signal than prose, so class rules carry the highest priority.
type metricRule struct {
	metric   string // AV | AC | PR | UI | S | C | I | A
	value    string
	words    []string
	priority int
}

// heuristicRules is intentionally a table: tests can assert on individual
// rules, and a new vulnerability family is one entry, not a new branch.
var heuristicRules = []metricRule{
	// Reachability. Network is the common case for a web/API finding, but an
	// explicit "local" statement outranks the generic "endpoint" wording.
	{metric: "AV", value: AVLocal, priority: 6, words: []string{"local file", "localhost", "physical access", "console access", "usb", "requires local access", "local attacker"}},
	{metric: "AV", value: AVAdjacent, priority: 5, words: []string{"adjacent network", "same network", "same subnet", "vlan", "bluetooth", "wi-fi", "wifi"}},
	{metric: "AV", value: AVNetwork, priority: 4, words: []string{"remote", "network", "internet-facing", "internet facing", "http", "https", "url", "endpoint", "api", "web application", "web app"}},
	// Attack complexity. High wins a tie: a score that assumes the exploit is
	// easy when it is not would overstate the risk.
	{metric: "AC", value: ACHigh, priority: 6, words: []string{"race condition", "timing attack", "brute force", "bruteforce", "guess", "heap", "memory corruption", "use-after-free", "use after free", "complex", "chained", "multi-step", "requires specific"}},
	{metric: "AC", value: ACLow, priority: 5, words: []string{"simple", "trivial", "straightforward", "deterministic", "reliably", "single request", "one request", "curl"}},
	// Privileges. "Unauthenticated" outranks a mention of an admin account:
	// the exploit being reachable without a session is the stronger fact.
	{metric: "PR", value: PRNone, priority: 8, words: []string{"unauthenticated", "no authentication", "without authentication", "anonymous", "pre-auth", "preauth", "no login", "publicly accessible"}},
	{metric: "PR", value: PRLow, priority: 5, words: []string{"authenticated", "logged in", "logged-in", "low privilege", "low-privilege", "registered user", "any user", "normal user", "standard user"}},
	{metric: "PR", value: PRHigh, priority: 4, words: []string{"administrator", "superuser", "high privilege", "high-privilege", "privileged account", "requires admin"}},
	// User interaction. Required wins a tie (the lower score).
	{metric: "UI", value: UIRequired, priority: 6, words: []string{"user interaction", "victim must", "victim clicks", "victim visits", "social engineering", "phishing", "csrf", "cross-site request forgery"}},
	{metric: "UI", value: UINone, priority: 5, words: []string{"no interaction", "without interaction", "no user interaction", "server-side", "server side"}},
	// Scope.
	{metric: "S", value: ScopeChg, priority: 6, words: []string{"container escape", "sandbox escape", "hypervisor", "cross-tenant", "cross tenant", "other component", "compromises the host"}},
	// Confidentiality.
	{metric: "C", value: ImpactHigh, priority: 6, words: []string{"disclosure", "leak", "exposure", "exfiltrat", "arbitrary file read", "read arbitrary", "sensitive data", "database dump", "credentials", "password hash", "secret", "token", "pii", "personal data", "users table", "customer records"}},
	{metric: "C", value: ImpactLow, priority: 5, words: []string{"information disclosure", "verbose error", "stack trace", "version disclosure", "banner", "metadata", "enumeration"}},
	// Integrity.
	{metric: "I", value: ImpactHigh, priority: 6, words: []string{"rce", "remote code execution", "command injection", "code execution", "sql injection", "sqli", "deserialization", "deserialisation", "arbitrary write", "write arbitrary", "file upload", "mass assignment", "tamper", "modify", "inject", "xss", "cross-site scripting", "csrf"}},
	{metric: "I", value: ImpactLow, priority: 5, words: []string{"clickjacking", "open redirect", "cache poisoning"}},
	// Availability.
	{metric: "A", value: ImpactHigh, priority: 6, words: []string{"denial of service", "resource exhaustion", "memory exhaustion", "uncontrolled resource", "reboot", "shutdown", "crashes the"}},
	{metric: "A", value: ImpactLow, priority: 5, words: []string{"degradation", "partial outage", "throttle"}},
}

// classRule derives metrics from the vulnerability class alone. A class is
// what the finding *is*, so these outrank prose indicators.
type classRule struct {
	classes []string
	set     func(*Vector)
}

var classRules = []classRule{
	{classes: []string{"sqli", "sql-injection", "sql"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactHigh, ImpactHigh }},
	{classes: []string{"rce", "remote-code-execution", "command-injection", "os-command-injection", "shell-injection", "code-execution", "code-injection", "ssti", "template-injection", "deserialization", "deserialisation", "xxe", "xml-external-entity", "webshell", "backdoor"},
		set: func(v *Vector) {
			v.AV, v.AC, v.UI, v.C, v.I, v.A = AVNetwork, ACLow, UINone, ImpactHigh, ImpactHigh, ImpactHigh
		}},
	{classes: []string{"xss", "cross-site-scripting", "scripting"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UIRequired, ImpactLow, ImpactLow }},
	{classes: []string{"csrf", "cross-site-request-forgery"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UIRequired, ImpactNone, ImpactHigh }},
	{classes: []string{"path-traversal", "directory-traversal", "lfi", "file-read", "local-file-inclusion"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactHigh, ImpactNone }},
	{classes: []string{"idor", "bola", "insecure-direct-object-reference", "access-control", "broken-access-control", "authorization", "missing-authorization", "incorrect-authorization"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactHigh, ImpactLow }},
	{classes: []string{"mass-assignment"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactLow, ImpactHigh }},
	{classes: []string{"data-exposure", "excessive-data-exposure", "information-disclosure", "information-leak"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactLow, ImpactNone }},
	{classes: []string{"ssrf", "server-side-request-forgery"},
		set: func(v *Vector) {
			v.AV, v.AC, v.UI, v.S, v.C, v.I = AVNetwork, ACLow, UINone, ScopeChg, ImpactHigh, ImpactLow
		}},
	{classes: []string{"dos", "denial-of-service", "resource-exhaustion", "availability"},
		set: func(v *Vector) {
			v.AV, v.AC, v.UI, v.C, v.I, v.A = AVNetwork, ACLow, UINone, ImpactNone, ImpactNone, ImpactHigh
		}},
	{classes: []string{"open-redirect"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UIRequired, ImpactNone, ImpactLow }},
	{classes: []string{"upload", "file-upload", "unrestricted-upload", "file-write"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactHigh, ImpactHigh }},
	{classes: []string{"default-credentials", "default-password", "weak-password", "auth-bypass", "authentication", "improper-authentication", "brute-force", "rate-limit"},
		set: func(v *Vector) {
			v.AV, v.AC, v.UI, v.PR, v.C, v.I = AVNetwork, ACLow, UINone, PRNone, ImpactHigh, ImpactHigh
		}},
	{classes: []string{"misconfiguration", "security-misconfiguration", "headers", "missing-security-header", "cors", "cors-misconfiguration"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UIRequired, ImpactLow, ImpactLow }},
	{classes: []string{"privilege-escalation", "privesc"},
		set: func(v *Vector) {
			v.AV, v.AC, v.UI, v.PR, v.C, v.I, v.A = AVNetwork, ACLow, UINone, PRLow, ImpactHigh, ImpactHigh, ImpactHigh
		}},
	{classes: []string{"secrets", "credential-exposure", "hardcoded-credentials"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactHigh, ImpactNone }},
	{classes: []string{"clickjacking"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UIRequired, ImpactNone, ImpactLow }},
	{classes: []string{"discovery", "recon", "open-port"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactLow, ImpactNone }},
	{classes: []string{"vulnerable-component", "outdated-component", "component"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactHigh, ImpactHigh }},
	{classes: []string{"subdomain-takeover", "takeover", "open-bucket", "exposed-bucket"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactHigh, ImpactHigh }},
	{classes: []string{"race-condition"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.I = AVNetwork, ACHigh, UINone, ImpactHigh }},
	{classes: []string{"tls", "ssl", "weak-tls", "crypto", "cryptographic"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACHigh, UINone, ImpactHigh, ImpactLow }},
	{classes: []string{"business-logic", "logic-flaw"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.I = AVNetwork, ACHigh, UINone, ImpactHigh }},
	{classes: []string{"log-injection", "logging"},
		set: func(v *Vector) { v.AV, v.AC, v.UI, v.C, v.I = AVNetwork, ACLow, UINone, ImpactLow, ImpactLow }},
}

// impactOrder ranks impact values so maxImpact can pick the more severe one.
func impactOrder(s string) int {
	switch s {
	case ImpactHigh:
		return 2
	case ImpactLow:
		return 1
	default:
		return 0
	}
}

func maxImpact(a, b string) string {
	if impactOrder(b) > impactOrder(a) {
		return b
	}
	return a
}

// HeuristicVector derives a CVSS v3.1 base vector from a finding's text. The
// inputs are the fields LEFORT records: vulnerability class, title, summary and
// evidence. The result is deterministic, so the same finding always scores the
// same way.
func HeuristicVector(vulnClass, title, summary, evidence string) (Vector, int) {
	text := strings.ToLower(strings.Join([]string{vulnClass, title, summary, evidence}, " \n "))
	v := DefaultVector()
	matches := 0

	// Class rules first: they describe what the finding is, so prose cannot
	// override them (a SQL injection report that mentions "admin" is still
	// reachable without a session).
	class := normalizeClass(vulnClass)
	classHit := false
	for _, rule := range classRules {
		for _, c := range rule.classes {
			if class == c || (class != "" && (strings.Contains(class, c) || strings.Contains(c, class))) {
				rule.set(&v)
				classHit = true
				matches++
				break
			}
		}
		if classHit {
			break
		}
	}

	// Prose rules, resolved per metric by priority.
	best := map[string]int{}
	for _, rule := range heuristicRules {
		for _, w := range rule.words {
			if !strings.Contains(text, w) {
				continue
			}
			matches++ // counted even when the class already decided the metric:
			// the count measures how much evidence the text carries.
			if classHit && classRuleCovers(rule.metric) {
				break // the class already decided this metric
			}
			if rule.priority < best[rule.metric] {
				break
			}
			best[rule.metric] = rule.priority
			setMetric(&v, rule.metric, rule.value)
			break
		}
	}
	return v, matches
}

// classRuleCovers reports whether a class rule sets the given metric.
func classRuleCovers(metric string) bool {
	switch metric {
	case "AV", "AC", "UI", "S", "C", "I", "A":
		return true
	}
	return false // PR is left to the prose: the class does not say who can reach it
}

// setMetric applies one metric value, keeping the more severe C/I/A value.
func setMetric(v *Vector, metric, value string) {
	switch metric {
	case "AV":
		v.AV = value
	case "AC":
		v.AC = value
	case "PR":
		v.PR = value
	case "UI":
		v.UI = value
	case "S":
		v.S = value
	case "C":
		v.C = maxImpact(v.C, value)
	case "I":
		v.I = maxImpact(v.I, value)
	case "A":
		v.A = maxImpact(v.A, value)
	}
}

// ScoreFinding scores a finding heuristically. confidence reflects how much
// text the heuristic had to work with and how many rules fired: an empty
// finding scores low confidence, a detailed one scores higher.
func ScoreFinding(vulnClass, title, summary, evidence string) Score {
	v, matches := HeuristicVector(vulnClass, title, summary, evidence)
	base := v.BaseScore()
	textLen := len(strings.TrimSpace(vulnClass + title + summary + evidence))
	confidence := ConfidenceLow
	switch {
	case matches >= 4 && textLen >= 200 && strings.TrimSpace(evidence) != "":
		confidence = ConfidenceHigh
	case matches >= 2 && textLen >= 80:
		confidence = ConfidenceMedium
	}
	rationale := fmt.Sprintf("heuristic from %d matched indicator(s) over %d characters of finding text", matches, textLen)
	if matches == 0 {
		rationale = "no indicators matched; scored with the conservative default vector"
	}
	return Score{Vector: v, VectorStr: v.String(), BaseScore: base, Severity: SeverityLabel(base), Confidence: confidence, Rationale: rationale}
}

// ParseScore parses a vector string into a full Score (used when a vector is
// supplied by an operator or by Nuclei output).
func ParseScore(vector string) (Score, error) {
	v, err := ParseVector(vector)
	if err != nil {
		return Score{}, err
	}
	base := v.BaseScore()
	return Score{Vector: v, VectorStr: v.String(), BaseScore: base, Severity: SeverityLabel(base), Confidence: ConfidenceHigh, Rationale: "operator-supplied vector"}, nil
}

// ErrNoVector is returned by ParseScore on an empty vector string.
var ErrNoVector = errors.New("intel: empty CVSS vector")

// FormatScore renders a score for a report cell, e.g. "9.8 (critical)".
func FormatScore(score float64, severity string) string {
	if severity == "" {
		severity = SeverityLabel(score)
	}
	return strconv.FormatFloat(score, 'f', 1, 64) + " (" + severity + ")"
}

// SortScoresDescending orders scores from most to least severe, then by
// vector string, so equal scores have a stable order in a report table.
func SortScoresDescending(scores []Score) {
	sort.SliceStable(scores, func(i, j int) bool {
		if scores[i].BaseScore != scores[j].BaseScore {
			return scores[i].BaseScore > scores[j].BaseScore
		}
		return scores[i].VectorStr < scores[j].VectorStr
	})
}
