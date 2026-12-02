// Package secrets scans captured HTTP responses, JavaScript and HTML for leaked
// credentials. A regex rule set with entropy checking cuts false positives; the
// full secret value is written to the local evidence store, while reports only
// ever see a redacted preview.
package secrets

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule is one credential pattern.
type Rule struct {
	ID          string  `yaml:"id" json:"id"`
	Description string  `yaml:"description" json:"description"`
	Regex       string  `yaml:"regex" json:"regex"`
	Group       int     `yaml:"group" json:"group"` // capture group holding the secret (0 = whole match)
	Entropy     float64 `yaml:"entropy" json:"entropy"`
	Severity    string  `yaml:"severity" json:"severity"`
}

// rulesFile is the on-disk shape.
type rulesFile struct {
	Rules []Rule `yaml:"rules" json:"rules"`
}

// DefaultRules is the built-in rule set.
func DefaultRules() []Rule {
	return []Rule{
		{ID: "aws-access-key", Description: "AWS access key id", Regex: `\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`, Entropy: 3.0, Severity: "high"},
		{ID: "aws-secret-key", Description: "AWS secret access key", Regex: `(?i)aws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})`, Group: 1, Entropy: 4.0, Severity: "critical"},
		{ID: "gcp-api-key", Description: "Google API key", Regex: `\bAIza[0-9A-Za-z\-_]{35}\b`, Entropy: 3.0, Severity: "high"},
		{ID: "gcp-private-key", Description: "GCP service-account private key", Regex: `"private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----`, Severity: "critical"},
		{ID: "azure-storage-key", Description: "Azure storage account key", Regex: `(?i)AccountKey=([A-Za-z0-9+/=]{40,})`, Group: 1, Entropy: 4.0, Severity: "critical"},
		{ID: "private-key-block", Description: "Private key block", Regex: `-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`, Severity: "critical"},
		{ID: "slack-token", Description: "Slack token", Regex: `xox[baprs]-[0-9A-Za-z-]{10,}`, Entropy: 3.0, Severity: "high"},
		{ID: "stripe-key", Description: "Stripe secret key", Regex: `\bsk_live_[0-9A-Za-z]{20,}\b`, Entropy: 3.5, Severity: "critical"},
		{ID: "github-token", Description: "GitHub token", Regex: `\bgh[pousr]_[A-Za-z0-9]{30,}\b`, Entropy: 3.5, Severity: "high"},
		{ID: "generic-api-key", Description: "Generic API key", Regex: `(?i)(?:api[_-]?key|apikey|access[_-]?token)\s*[:=]\s*["']?([A-Za-z0-9_\-]{16,})`, Group: 1, Entropy: 3.5, Severity: "medium"},
		{ID: "bearer-token", Description: "Bearer token", Regex: `(?i)bearer\s+([A-Za-z0-9\-._~+/]{20,}=*)`, Group: 1, Entropy: 3.5, Severity: "high"},
		{ID: "jwt", Description: "JSON Web Token", Regex: `\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`, Entropy: 3.0, Severity: "medium"},
		{ID: "connection-string", Description: "Database connection string with credentials", Regex: `(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s"'<>]+:[^\s"'<>]+@[^\s"'<>]+`, Severity: "critical"},
		{ID: "basic-auth-url", Description: "Basic authentication in URL", Regex: `(?i)https?://[^/\s:@]+:([^/\s@]+)@`, Group: 1, Entropy: 2.0, Severity: "high"},
	}
}

// ParseRules parses a YAML or JSON rules document. A bare list is accepted too.
func ParseRules(data []byte) ([]Rule, error) {
	var f rulesFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("secrets: parse rules: %w", err)
	}
	if len(f.Rules) == 0 {
		var bare []Rule
		if err := yaml.Unmarshal(data, &bare); err != nil {
			return nil, fmt.Errorf("secrets: parse rules: %w", err)
		}
		f.Rules = bare
	}
	if len(f.Rules) == 0 {
		return nil, fmt.Errorf("secrets: rules file contains no rules")
	}
	for i := range f.Rules {
		if f.Rules[i].ID == "" || f.Rules[i].Regex == "" {
			return nil, fmt.Errorf("secrets: rule %d needs id and regex", i)
		}
		if _, err := regexp.Compile(f.Rules[i].Regex); err != nil {
			return nil, fmt.Errorf("secrets: rule %s: %w", f.Rules[i].ID, err)
		}
	}
	return f.Rules, nil
}

// LoadRules reads a rules file. A missing file yields the default rule set, so
// a deployment without a custom file still scans.
func LoadRules(path string) ([]Rule, error) {
	if strings.TrimSpace(path) == "" {
		return DefaultRules(), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultRules(), nil
		}
		return nil, fmt.Errorf("secrets: read rules: %w", err)
	}
	return ParseRules(data)
}
