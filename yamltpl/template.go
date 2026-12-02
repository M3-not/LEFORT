// Package yamltpl is a lightweight, dependency-free YAML template engine for
// active checks. It runs when Nuclei is not installed and emits the same
// scan.Finding shape as the native Nuclei runner, so deduplication, evidence
// binding and reporting are uniform across engines.
//
// The schema is deliberately small: HTTP and DNS request builders, status /
// word / regex / size matchers, extractors, and severity/CVSS metadata.
package yamltpl

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed templates/*.yaml
var builtinFS embed.FS

// Template is one YAML-defined check.
type Template struct {
	ID   string        `yaml:"id"`
	Info Info          `yaml:"info"`
	HTTP []HTTPRequest `yaml:"http"`
	DNS  []DNSRequest  `yaml:"dns"`
}

// Info carries the finding metadata.
type Info struct {
	Name           string         `yaml:"name"`
	Severity       string         `yaml:"severity"`
	Description    string         `yaml:"description"`
	Tags           []string       `yaml:"tags"`
	Classification Classification `yaml:"classification"`
}

// Classification carries CVE/CWE/CVSS metadata.
type Classification struct {
	CVEID       []string `yaml:"cve-id"`
	CWEID       []string `yaml:"cwe-id"`
	CVSSScore   float64  `yaml:"cvss-score"`
	CVSSMetrics string   `yaml:"cvss-metrics"`
}

// HTTPRequest builds one or more HTTP requests.
type HTTPRequest struct {
	Method            string            `yaml:"method"`
	Path              []string          `yaml:"path"`
	Headers           map[string]string `yaml:"headers"`
	Body              string            `yaml:"body"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Matchers          []Matcher         `yaml:"matchers"`
	Extractors        []Extractor       `yaml:"extractors"`
}

// DNSRequest builds one DNS query.
type DNSRequest struct {
	Name              string    `yaml:"name"`
	Type              string    `yaml:"type"`
	MatchersCondition string    `yaml:"matchers-condition"`
	Matchers          []Matcher `yaml:"matchers"`
}

// Matcher is one condition over a response part.
type Matcher struct {
	Type      string   `yaml:"type"`   // status | word | regex | size
	Part      string   `yaml:"part"`   // body | header | all | answer
	Status    []int    `yaml:"status"` // type=status
	Words     []string `yaml:"words"`  // type=word
	Regex     []string `yaml:"regex"`  // type=regex
	Size      int      `yaml:"size"`   // type=size
	Negative  bool     `yaml:"negative"`
	Condition string   `yaml:"condition"` // and | or (within this matcher)
}

// Extractor pulls values out of a matched response.
type Extractor struct {
	Type  string   `yaml:"type"` // regex | word
	Part  string   `yaml:"part"` // body | header | all | answer
	Regex []string `yaml:"regex"`
	Words []string `yaml:"words"`
	Group int      `yaml:"group"`
}

// Parse parses and validates one template.
func Parse(data []byte) (*Template, error) {
	var t Template
	if err := yaml.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("yamltpl: parse: %w", err)
	}
	if err := t.Validate(); err != nil {
		return nil, err
	}
	return &t, nil
}

// Validate checks the required fields and matcher shapes.
func (t *Template) Validate() error {
	if strings.TrimSpace(t.ID) == "" {
		return fmt.Errorf("yamltpl: template id is required")
	}
	if strings.TrimSpace(t.Info.Name) == "" {
		return fmt.Errorf("yamltpl: %s: info.name is required", t.ID)
	}
	if len(t.HTTP) == 0 && len(t.DNS) == 0 {
		return fmt.Errorf("yamltpl: %s: at least one http or dns request is required", t.ID)
	}
	switch strings.ToLower(strings.TrimSpace(t.Info.Severity)) {
	case "critical", "high", "medium", "low", "info", "":
	default:
		return fmt.Errorf("yamltpl: %s: invalid severity %q", t.ID, t.Info.Severity)
	}
	for i, r := range t.HTTP {
		if len(r.Matchers) == 0 {
			return fmt.Errorf("yamltpl: %s: http[%d] has no matchers", t.ID, i)
		}
		for j, m := range r.Matchers {
			if err := validateMatcher(m); err != nil {
				return fmt.Errorf("yamltpl: %s: http[%d].matchers[%d]: %w", t.ID, i, j, err)
			}
		}
	}
	for i, r := range t.DNS {
		if len(r.Matchers) == 0 {
			return fmt.Errorf("yamltpl: %s: dns[%d] has no matchers", t.ID, i)
		}
		for j, m := range r.Matchers {
			if err := validateMatcher(m); err != nil {
				return fmt.Errorf("yamltpl: %s: dns[%d].matchers[%d]: %w", t.ID, i, j, err)
			}
		}
	}
	return nil
}

func validateMatcher(m Matcher) error {
	switch strings.ToLower(strings.TrimSpace(m.Type)) {
	case "status":
		if len(m.Status) == 0 {
			return fmt.Errorf("status matcher needs status codes")
		}
	case "word":
		if len(m.Words) == 0 {
			return fmt.Errorf("word matcher needs words")
		}
	case "regex":
		if len(m.Regex) == 0 {
			return fmt.Errorf("regex matcher needs regex patterns")
		}
	case "size":
	default:
		return fmt.Errorf("unknown matcher type %q", m.Type)
	}
	return nil
}

// LoadDir parses every *.yaml / *.yml file under dir, sorted by id.
func LoadDir(dir string) ([]*Template, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("yamltpl: read %s: %w", dir, err)
	}
	var out []*Template
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		t, err := Parse(data)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Builtins returns the starter templates embedded in the binary.
func Builtins() ([]*Template, error) {
	entries, err := builtinFS.ReadDir("templates")
	if err != nil {
		return nil, err
	}
	var out []*Template
	for _, e := range entries {
		data, err := builtinFS.ReadFile("templates/" + e.Name())
		if err != nil {
			return nil, err
		}
		t, err := Parse(data)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
