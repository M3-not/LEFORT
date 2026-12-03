package intel

import (
	"sort"
	"strconv"
	"strings"
)

// OWASP Top 10 (2021) categories.
var OWASPTop10 = []struct {
	ID       string
	Name     string
	Keywords []string
	CWE      []string
}{
	{"A01:2021", "Broken Access Control", []string{"idor", "bola", "authorization", "access control", "privilege escalation", "privesc", "csrf", "path traversal", "directory traversal", "forced browsing", "cors"}, []string{"22", "200", "284", "352", "639", "862", "863", "918"}},
	{"A02:2021", "Cryptographic Failures", []string{"tls", "ssl", "crypto", "encryption", "cipher", "weak hash", "md5", "sha1", "plaintext password", "certificate", "cleartext", "hardcoded secret"}, []string{"261", "296", "310", "319", "321", "322", "326", "327", "328", "330"}},
	{"A03:2021", "Injection", []string{"injection", "sqli", "sql injection", "xss", "cross-site scripting", "command injection", "ldap", "xpath", "template injection", "ssti", "deserialization", "xxe", "nosql"}, []string{"20", "74", "77", "78", "79", "89", "90", "91", "94", "116", "502", "917"}},
	{"A04:2021", "Insecure Design", []string{"business logic", "logic flaw", "insecure design", "missing rate limit", "no rate limit", "workflow bypass", "race condition"}, []string{"209", "256", "501", "522", "840"}},
	{"A05:2021", "Security Misconfiguration", []string{"misconfiguration", "default credential", "default password", "verbose error", "stack trace", "debug mode", "directory listing", "missing security header", "open bucket", "exposed admin", "unnecessary feature"}, []string{"2", "11", "13", "15", "16", "260", "315", "489", "942"}},
	{"A06:2021", "Vulnerable and Outdated Components", []string{"vulnerable component", "outdated", "end of life", "eol", "cve-", "unpatched", "known vulnerability", "library version", "framework version"}, []string{"937", "1035", "1104"}},
	{"A07:2021", "Identification and Authentication Failures", []string{"authentication", "auth bypass", "weak password", "session fixation", "session management", "credential stuffing", "brute force", "mfa", "password reset", "jwt", "token validation"}, []string{"287", "288", "290", "294", "295", "297", "300", "384", "613", "620", "640", "798"}},
	{"A08:2021", "Software and Data Integrity Failures", []string{"deserialization", "deserialisation", "unsigned", "supply chain", "integrity", "ci/cd", "auto-update", "untrusted data"}, []string{"345", "353", "426", "494", "502", "565", "784", "829", "830", "915"}},
	{"A09:2021", "Security Logging and Monitoring Failures", []string{"logging", "monitoring", "audit log", "no alert", "log injection", "insufficient logging"}, []string{"117", "223", "532", "778"}},
	{"A10:2021", "Server-Side Request Forgery (SSRF)", []string{"ssrf", "server-side request forgery", "server side request forgery", "open redirect"}, []string{"918"}},
}

// CWETop25 is the 2024 CWE Top 25 most dangerous software weaknesses.
var CWETop25 = []struct {
	Rank int
	ID   string
	Name string
}{
	{1, "79", "Cross-site Scripting"},
	{2, "787", "Out-of-bounds Write"},
	{3, "89", "SQL Injection"},
	{4, "352", "Cross-Site Request Forgery"},
	{5, "22", "Path Traversal"},
	{6, "125", "Out-of-bounds Read"},
	{7, "78", "OS Command Injection"},
	{8, "416", "Use After Free"},
	{9, "862", "Missing Authorization"},
	{10, "434", "Unrestricted Upload of File with Dangerous Type"},
	{11, "94", "Code Injection"},
	{12, "20", "Improper Input Validation"},
	{13, "77", "Command Injection"},
	{14, "287", "Improper Authentication"},
	{15, "269", "Improper Privilege Management"},
	{16, "502", "Deserialization of Untrusted Data"},
	{17, "200", "Exposure of Sensitive Information"},
	{18, "863", "Incorrect Authorization"},
	{19, "918", "Server-Side Request Forgery"},
	{20, "119", "Improper Restriction of Operations within Memory Buffer"},
	{21, "476", "NULL Pointer Dereference"},
	{22, "798", "Use of Hard-coded Credentials"},
	{23, "190", "Integer Overflow or Wraparound"},
	{24, "400", "Uncontrolled Resource Consumption"},
	{25, "306", "Missing Authentication for Critical Function"},
}

// cweByClass maps a normalized vulnerability class to the CWE LEFORT records
// when NVD has no answer. The ids are the canonical ones for each family.
var cweByClass = map[string]string{
	"sqli": "89", "sql-injection": "89", "sql": "89",
	"xss": "79", "cross-site-scripting": "79", "scripting": "79",
	"csrf": "352", "cross-site-request-forgery": "352",
	"path-traversal": "22", "directory-traversal": "22", "lfi": "22", "file-read": "22",
	"command-injection": "78", "os-command-injection": "78", "shell-injection": "78",
	"rce": "94", "remote-code-execution": "94", "code-execution": "94", "ssti": "94",
	"deserialization": "502", "deserialisation": "502",
	"xxe": "611", "xml-external-entity": "611",
	"ssrf": "918", "server-side-request-forgery": "918",
	"idor": "639", "bola": "639", "insecure-direct-object-reference": "639",
	"access-control": "284", "broken-access-control": "284", "authorization": "863", "missing-authorization": "862",
	"auth-bypass": "287", "authentication": "287", "improper-authentication": "287",
	"default-credentials": "1392", "default-password": "1392",
	"hardcoded-credentials": "798", "secrets": "798", "credential-exposure": "798",
	"open-redirect": "601",
	"file-upload":   "434", "upload": "434", "unrestricted-upload": "434",
	"information-disclosure": "200", "data-exposure": "200", "excessive-data-exposure": "200",
	"misconfiguration": "16", "security-misconfiguration": "16",
	"missing-security-header": "693", "headers": "693",
	"clickjacking": "1021",
	"cors":         "942", "cors-misconfiguration": "942",
	"dos": "400", "denial-of-service": "400", "resource-exhaustion": "400",
	"race-condition": "362",
	"open-bucket":    "284", "exposed-bucket": "284",
	"mass-assignment":      "915",
	"subdomain-takeover":   "284",
	"vulnerable-component": "1104", "outdated-component": "1104",
	"privilege-escalation": "269", "privesc": "269",
	"weak-password": "521", "weak-password-policy": "521",
	"tls": "326", "ssl": "326", "weak-tls": "326", "crypto": "327",
	"log-injection": "117", "logging": "778",
	"open-port": "284", "discovery": "200",
	"webshell": "434", "backdoor": "506",
	"business-logic": "840", "logic-flaw": "840",
}

// InferCWE returns the CWE id most likely to describe a finding, using the
// vulnerability class first and the free text second. Empty when nothing
// matches; callers render "unmapped" rather than inventing one.
func InferCWE(vulnClass, title, summary string) string {
	class := normalizeClass(vulnClass)
	if id, ok := cweByClass[class]; ok {
		return id
	}
	// Class may be a longer phrase containing a known family.
	if class != "" {
		keys := make([]string, 0, len(cweByClass))
		for k := range cweByClass {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
		for _, k := range keys {
			if strings.Contains(class, k) {
				return cweByClass[k]
			}
		}
	}
	// Normalize separators so "server-side request forgery" and
	// "server_side_request_forgery" both match the hyphenated class keys.
	text := strings.ToLower(strings.Join([]string{title, summary}, " \n "))
	text = strings.NewReplacer("-", " ", "_", " ", "/", " ").Replace(text)
	// Longest class name first: "sql injection" must beat "sql".
	keys := make([]string, 0, len(cweByClass))
	for k := range cweByClass {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		if strings.Contains(text, strings.ReplaceAll(k, "-", " ")) {
			return cweByClass[k]
		}
	}
	return ""
}

// CWEID normalizes "CWE-89", "cwe_89" and "89" to "89".
func CWEID(s string) string {
	s = strings.TrimSpace(strings.ToUpper(s))
	s = strings.TrimPrefix(s, "CWE-")
	s = strings.TrimPrefix(s, "CWE_")
	s = strings.TrimPrefix(s, "CWE")
	s = strings.TrimLeft(s, "-_ ")
	if _, err := strconv.Atoi(s); err != nil {
		return ""
	}
	return s
}

// OWASPMatch is one OWASP Top 10 category a finding falls under.
type OWASPMatch struct {
	ID   string
	Name string
}

// MapOWASP returns every OWASP Top 10 category the finding matches. A finding
// can match more than one (an IDOR that also leaks data is A01 and A02-adjacent
// only when crypto is involved), so the result is a list.
func MapOWASP(vulnClass, title, summary, evidence, cwe string) []OWASPMatch {
	class := normalizeClass(vulnClass)
	text := strings.ToLower(strings.Join([]string{class, title, summary, evidence}, " \n "))
	cwe = CWEID(cwe)
	var out []OWASPMatch
	for _, cat := range OWASPTop10 {
		hit := false
		if cwe != "" {
			for _, c := range cat.CWE {
				if c == cwe {
					hit = true
					break
				}
			}
		}
		if !hit {
			for _, k := range cat.Keywords {
				if strings.Contains(text, k) {
					hit = true
					break
				}
			}
		}
		if hit {
			out = append(out, OWASPMatch{ID: cat.ID, Name: cat.Name})
		}
	}
	return out
}

// CWEInTop25 reports the rank of a CWE in the 2024 CWE Top 25, or 0.
func CWEInTop25(cwe string) int {
	cwe = CWEID(cwe)
	if cwe == "" {
		return 0
	}
	for _, e := range CWETop25 {
		if e.ID == cwe {
			return e.Rank
		}
	}
	return 0
}

// ComplianceRow is one line of the report's compliance checklist.
type ComplianceRow struct {
	Framework string `json:"framework"` // "OWASP Top 10 2021" | "CWE Top 25 2024"
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"` // "fail" | "not-tested"
	Evidence  string `json:"evidence,omitempty"`
}

// ComplianceChecklist builds the checklist for a set of findings. Categories
// with at least one finding are "fail"; the rest are "not-tested" — never
// "pass", because a penetration test that did not look for something cannot
// certify its absence.
func ComplianceChecklist(findings []ComplianceInput) []ComplianceRow {
	owaspHit := map[string][]string{}
	cweHit := map[string][]string{}
	for _, f := range findings {
		for _, m := range MapOWASP(f.VulnClass, f.Title, f.Summary, f.Evidence, f.CWE) {
			owaspHit[m.ID] = append(owaspHit[m.ID], f.Title)
		}
		if id := CWEID(f.CWE); id != "" && CWEInTop25(id) > 0 {
			cweHit[id] = append(cweHit[id], f.Title)
		}
	}
	var rows []ComplianceRow
	for _, cat := range OWASPTop10 {
		row := ComplianceRow{Framework: "OWASP Top 10 2021", ID: cat.ID, Name: cat.Name, Status: "not-tested"}
		if hits := owaspHit[cat.ID]; len(hits) > 0 {
			row.Status = "fail"
			row.Evidence = joinTitles(hits)
		}
		rows = append(rows, row)
	}
	for _, e := range CWETop25 {
		row := ComplianceRow{Framework: "CWE Top 25 2024", ID: "CWE-" + e.ID, Name: e.Name, Status: "not-tested"}
		if hits := cweHit[e.ID]; len(hits) > 0 {
			row.Status = "fail"
			row.Evidence = joinTitles(hits)
		}
		rows = append(rows, row)
	}
	return rows
}

// ComplianceInput is the per-finding data the checklist needs.
type ComplianceInput struct {
	Title     string
	VulnClass string
	Summary   string
	Evidence  string
	CWE       string
}

// joinTitles renders at most three finding titles, then a count.
func joinTitles(titles []string) string {
	const max = 3
	if len(titles) <= max {
		return strings.Join(titles, "; ")
	}
	return strings.Join(titles[:max], "; ") + "; and " + strconv.Itoa(len(titles)-max) + " more"
}
