package intel

import (
	"encoding/json"
	"os"
	"strings"
)

// Kill-chain stages, in order. They mirror the MITRE ATT&CK tactics a
// penetration test can demonstrate, and drive the report's Attack Path section.
const (
	StageInitialAccess       = "initial-access"
	StageExecution           = "execution"
	StagePersistence         = "persistence"
	StagePrivilegeEscalation = "privilege-escalation"
	StageLateralMovement     = "lateral-movement"
	StageExfiltration        = "exfiltration"
)

// KillChainStages lists the stages in the order a report renders them.
var KillChainStages = []string{
	StageInitialAccess, StageExecution, StagePersistence,
	StagePrivilegeEscalation, StageLateralMovement, StageExfiltration,
}

// StageLabel is the human-readable name of a kill-chain stage.
func StageLabel(stage string) string {
	switch stage {
	case StageInitialAccess:
		return "Initial Access"
	case StageExecution:
		return "Execution"
	case StagePersistence:
		return "Persistence"
	case StagePrivilegeEscalation:
		return "Privilege Escalation"
	case StageLateralMovement:
		return "Lateral Movement"
	case StageExfiltration:
		return "Exfiltration"
	}
	return stage
}

// AttackMapping is the ATT&CK classification of one finding.
type AttackMapping struct {
	Tactic      string `json:"tactic"`       // human-readable tactic, e.g. "Initial Access"
	TacticID    string `json:"tactic_id"`    // TA0001
	Technique   string `json:"technique"`    // "Exploit Public-Facing Application"
	TechniqueID string `json:"technique_id"` // T1190
	Stage       string `json:"stage"`        // kill-chain stage key
	Source      string `json:"source"`       // "builtin" | "stix"
}

// attackTechnique is one row of the built-in ATT&CK table. It is a subset of
// the enterprise matrix: the techniques a web/API penetration test can
// actually evidence. A full STIX bundle can be loaded at runtime with
// LoadSTIX, which takes precedence over these rows.
type attackTechnique struct {
	ID        string
	Name      string
	Tactic    string
	TacticID  string
	Stage     string
	Keywords  []string
	VulnClass []string
}

// builtinAttack is the offline fallback. Keeping it in code means ATT&CK
// mapping works with no network and no data files, which is the common case
// for an air-gapped engagement.
var builtinAttack = []attackTechnique{
	{ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "Initial Access", TacticID: "TA0001", Stage: StageInitialAccess,
		Keywords:  []string{"sqli", "sql injection", "injection", "rce", "remote code execution", "deserialization", "log4j", "struts", "spring4shell", "vulnerable component", "cve-", "path traversal", "directory traversal", "lfi", "rfi", "file inclusion", "xxe"},
		VulnClass: []string{"injection", "rce", "sqli", "deserialization", "xxe", "lfi", "rfi", "component"}},
	{ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "Initial Access", TacticID: "TA0001", Stage: StageInitialAccess,
		Keywords:  []string{"subdomain takeover", "default credential", "default password", "weak password", "misconfiguration", "exposed admin", "exposed panel", "open s3", "exposed bucket", "unauth"},
		VulnClass: []string{"misconfiguration", "takeover", "exposure"}},
	{ID: "T1078", Name: "Valid Accounts", Tactic: "Initial Access", TacticID: "TA0001", Stage: StageInitialAccess,
		Keywords:  []string{"default credentials", "default login", "hard-coded credential", "hardcoded credential", "leaked credential", "credential stuffing", "password reuse"},
		VulnClass: []string{"credentials", "default-credentials", "default-password", "authentication", "auth-bypass"}},
	{ID: "T1110", Name: "Brute Force", Tactic: "Credential Access", TacticID: "TA0006", Stage: StageInitialAccess,
		Keywords:  []string{"brute force", "bruteforce", "password spraying", "weak password policy", "no rate limit", "unlimited login attempts", "account lockout"},
		VulnClass: []string{"brute-force", "rate-limit"}},
	{ID: "T1059", Name: "Command and Scripting Interpreter", Tactic: "Execution", TacticID: "TA0002", Stage: StageExecution,
		Keywords:  []string{"command injection", "os command", "shell injection", "rce", "remote code execution", "code execution", "eval", "template injection", "ssti"},
		VulnClass: []string{"command-injection", "rce", "ssti", "code-execution"}},
	{ID: "T1059.007", Name: "JavaScript", Tactic: "Execution", TacticID: "TA0002", Stage: StageExecution,
		Keywords:  []string{"xss", "cross-site scripting", "cross site scripting", "dom-based", "stored xss", "reflected xss"},
		VulnClass: []string{"xss", "scripting"}},
	{ID: "T1105", Name: "Ingress Tool Transfer", Tactic: "Command and Control", TacticID: "TA0011", Stage: StagePersistence,
		Keywords:  []string{"file upload", "unrestricted upload", "arbitrary file write", "webshell", "web shell"},
		VulnClass: []string{"upload", "file-write"}},
	{ID: "T1505.003", Name: "Web Shell", Tactic: "Persistence", TacticID: "TA0003", Stage: StagePersistence,
		Keywords:  []string{"webshell", "web shell", "backdoor", "persistence", "implant"},
		VulnClass: []string{"webshell", "persistence", "backdoor"}},
	{ID: "T1068", Name: "Exploitation for Privilege Escalation", Tactic: "Privilege Escalation", TacticID: "TA0004", Stage: StagePrivilegeEscalation,
		Keywords:  []string{"privilege escalation", "privesc", "local root", "sudo", "setuid", "suid", "kernel exploit", "container escape", "role escalation"},
		VulnClass: []string{"privilege-escalation", "privesc"}},
	{ID: "T1548", Name: "Abuse Elevation Control Mechanism", Tactic: "Privilege Escalation", TacticID: "TA0004", Stage: StagePrivilegeEscalation,
		Keywords:  []string{"mass assignment", "role manipulation", "permission bypass", "authorization bypass", "broken access control", "missing authorization", "idor", "bola", "insecure direct object"},
		VulnClass: []string{"access-control", "idor", "authorization", "mass-assignment"}},
	{ID: "T1021", Name: "Remote Services", Tactic: "Lateral Movement", TacticID: "TA0008", Stage: StageLateralMovement,
		Keywords:  []string{"lateral movement", "smb", "ssh", "rdp", "winrm", "pivot", "internal network access", "ssrf to internal"},
		VulnClass: []string{"lateral-movement", "pivot"}},
	{ID: "T1090", Name: "Proxy", Tactic: "Command and Control", TacticID: "TA0011", Stage: StageLateralMovement,
		Keywords:  []string{"ssrf", "server-side request forgery", "server side request forgery", "open proxy", "open redirect"},
		VulnClass: []string{"ssrf", "open-redirect"}},
	{ID: "T1005", Name: "Data from Local System", Tactic: "Collection", TacticID: "TA0009", Stage: StageExfiltration,
		Keywords:  []string{"arbitrary file read", "path traversal", "directory traversal", "lfi", "sensitive file", "backup file", "configuration file"},
		VulnClass: []string{"file-read", "lfi", "traversal"}},
	{ID: "T1213", Name: "Data from Information Repositories", Tactic: "Collection", TacticID: "TA0009", Stage: StageExfiltration,
		Keywords:  []string{"excessive data exposure", "data exposure", "idor", "bola", "information disclosure", "pii", "personal data", "sensitive data", "database dump", "api returns"},
		VulnClass: []string{"data-exposure", "excessive-data-exposure", "idor", "information-disclosure"}},
	{ID: "T1552", Name: "Unsecured Credentials", Tactic: "Credential Access", TacticID: "TA0006", Stage: StageExfiltration,
		Keywords:  []string{"credential exposure", "hardcoded secret", "api key", "token leak", "private key", "secret in", "credentials in"},
		VulnClass: []string{"secrets", "credential-exposure"}},
	{ID: "T1041", Name: "Exfiltration Over C2 Channel", Tactic: "Exfiltration", TacticID: "TA0010", Stage: StageExfiltration,
		Keywords:  []string{"exfiltration", "exfiltrate", "data theft", "dump", "extract data"},
		VulnClass: []string{"exfiltration"}},
	{ID: "T1499", Name: "Endpoint Denial of Service", Tactic: "Impact", TacticID: "TA0040", Stage: StageExecution,
		Keywords:  []string{"denial of service", "dos", "resource exhaustion", "crash", "uncontrolled resource"},
		VulnClass: []string{"dos", "availability"}},
	{ID: "T1046", Name: "Network Service Discovery", Tactic: "Discovery", TacticID: "TA0007", Stage: StageInitialAccess,
		Keywords:  []string{"port scan", "service discovery", "port exposure", "open port", "banner grab", "subdomain enumeration"},
		VulnClass: []string{"discovery", "recon"}},
	{ID: "T1592", Name: "Gather Victim Host Information", Tactic: "Reconnaissance", TacticID: "TA0043", Stage: StageInitialAccess,
		Keywords:  []string{"version disclosure", "stack trace", "verbose error", "technology fingerprint", "server header", "debug mode"},
		VulnClass: []string{"information-leak", "fingerprint"}},
	{ID: "T1562", Name: "Impair Defenses", Tactic: "Defense Evasion", TacticID: "TA0005", Stage: StagePersistence,
		Keywords:  []string{"security misconfiguration", "disabled logging", "missing security header", "cors misconfiguration", "clickjacking", "cache poisoning"},
		VulnClass: []string{"misconfiguration", "headers", "cors", "clickjacking"}},
}

// attackIndex is the runtime table: built-in rows plus anything loaded from
// STIX. The zero value is unusable, so lookups go through MapAttack.
var attackIndex []attackTechnique

func builtinTable() []attackTechnique {
	if attackIndex == nil {
		attackIndex = append([]attackTechnique(nil), builtinAttack...)
	}
	return attackIndex
}

// MapAttack classifies a finding into an ATT&CK technique and kill-chain
// stage. vulnClass is the strongest signal, so it is matched first; the free
// text is the fallback. An unmatched finding returns the zero mapping rather
// than a guess, and callers render "unmapped".
func MapAttack(vulnClass, title, summary, evidence string) AttackMapping {
	class := normalizeClass(vulnClass)
	text := strings.ToLower(strings.Join([]string{title, summary, evidence}, " \n "))
	table := builtinTable()

	// 1. Exact-ish class match.
	if class != "" {
		for _, t := range table {
			for _, c := range t.VulnClass {
				if c == class {
					return t.mapping()
				}
			}
		}
	}
	// 2. Class contained in a rule's class list (e.g. "sql_injection" ~ "sqli").
	// The longest matching token wins: "excessive-data-exposure" must beat the
	// generic "exposure" row, or every data-leak finding would map to initial
	// access.
	if class != "" {
		best, bestLen := -1, 0
		for i, t := range table {
			for _, c := range t.VulnClass {
				if !strings.Contains(class, c) && !strings.Contains(c, class) {
					continue
				}
				if len(c) > bestLen {
					best, bestLen = i, len(c)
				}
			}
		}
		if best >= 0 {
			return table[best].mapping()
		}
	}
	// 3. Keyword match over the free text, longest keyword first so
	// "cross-site scripting" wins over "xss" only when it is more specific.
	best := -1
	bestLen := 0
	for i, t := range table {
		for _, k := range t.Keywords {
			if strings.Contains(text, k) && len(k) > bestLen {
				best, bestLen = i, len(k)
			}
		}
	}
	if best >= 0 {
		return table[best].mapping()
	}
	return AttackMapping{}
}

func (t attackTechnique) mapping() AttackMapping {
	return AttackMapping{Tactic: t.Tactic, TacticID: t.TacticID, Technique: t.Name, TechniqueID: t.ID, Stage: t.Stage, Source: "builtin"}
}

// normalizeClass lowercases and collapses separators so "SQL Injection",
// "sql_injection" and "sql-injection" all compare equal.
func normalizeClass(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.NewReplacer(" ", "-", "_", "-", "/", "-").Replace(s)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.Trim(s, "-")
}

// stixBundle is the subset of a MITRE ATT&CK STIX 2.x bundle this package
// reads: attack-pattern objects and their external references.
type stixBundle struct {
	Objects []struct {
		Type            string `json:"type"`
		Name            string `json:"name"`
		KillChainPhases []struct {
			PhaseName string `json:"phase_name"`
		} `json:"kill_chain_phases"`
		ExternalReferences []struct {
			SourceName string `json:"source_name"`
			ExternalID string `json:"external_id"`
		} `json:"external_references"`
	} `json:"objects"`
}

// stixTacticIDs maps an ATT&CK kill-chain phase name to its tactic id.
var stixTacticIDs = map[string]string{
	"reconnaissance": "TA0043", "resource-development": "TA0042", "initial-access": "TA0001",
	"execution": "TA0002", "persistence": "TA0003", "privilege-escalation": "TA0004",
	"defense-evasion": "TA0005", "credential-access": "TA0006", "discovery": "TA0007",
	"lateral-movement": "TA0008", "collection": "TA0009", "command-and-control": "TA0011",
	"exfiltration": "TA0010", "impact": "TA0040",
}

// stageForTactic maps an ATT&CK tactic to the report's kill-chain stage.
func stageForTactic(tactic string) string {
	switch strings.ToLower(tactic) {
	case "initial-access", "reconnaissance", "resource-development":
		return StageInitialAccess
	case "execution", "impact":
		return StageExecution
	case "persistence", "defense-evasion":
		return StagePersistence
	case "privilege-escalation", "credential-access":
		return StagePrivilegeEscalation
	case "lateral-movement", "discovery", "command-and-control":
		return StageLateralMovement
	case "collection", "exfiltration":
		return StageExfiltration
	}
	return StageInitialAccess
}

// LoadSTIX loads a MITRE ATT&CK STIX bundle (enterprise-attack.json) and
// replaces the built-in table with the techniques it contains. Keywords are
// derived from the technique name so lookups keep working. A malformed file
// returns an error and leaves the existing table untouched.
func LoadSTIX(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return LoadSTIXBytes(b)
}

// LoadSTIXBytes is LoadSTIX for an in-memory bundle.
func LoadSTIXBytes(b []byte) error {
	var bundle stixBundle
	if err := json.Unmarshal(b, &bundle); err != nil {
		return err
	}
	var table []attackTechnique
	for _, o := range bundle.Objects {
		if o.Type != "attack-pattern" || o.Name == "" || len(o.KillChainPhases) == 0 {
			continue
		}
		id := ""
		for _, ref := range o.ExternalReferences {
			if strings.EqualFold(ref.SourceName, "mitre-attack") && ref.ExternalID != "" {
				id = ref.ExternalID
				break
			}
		}
		if id == "" {
			continue
		}
		phase := o.KillChainPhases[0].PhaseName
		table = append(table, attackTechnique{
			ID: id, Name: o.Name,
			Tactic:   humanTactic(phase),
			TacticID: stixTacticIDs[phase],
			Stage:    stageForTactic(phase),
			Keywords: []string{strings.ToLower(o.Name)},
		})
	}
	if len(table) == 0 {
		return errNoSTIXTechniques
	}
	// Keep the built-in rows: they carry the vuln-class vocabulary STIX does
	// not have. STIX rows are appended so they win keyword ties by length.
	attackIndex = append(append([]attackTechnique(nil), builtinAttack...), table...)
	return nil
}

var errNoSTIXTechniques = errNoSTIX("intel: STIX bundle contains no attack-pattern objects with a MITRE ATT&CK id")

type errNoSTIX string

func (e errNoSTIX) Error() string { return string(e) }

// humanTactic turns "initial-access" into "Initial Access".
func humanTactic(phase string) string {
	parts := strings.Split(phase, "-")
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, " ")
}

// ResetAttackTable restores the built-in table (used by tests after LoadSTIX).
func ResetAttackTable() {
	attackIndex = append([]attackTechnique(nil), builtinAttack...)
}
