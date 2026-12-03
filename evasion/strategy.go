package evasion

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Strategy is one vendor's configurable bypass module. It is loaded from YAML at
// runtime so operators can tune it without rebuilding.
type Strategy struct {
	Vendor        Vendor   `yaml:"vendor" json:"vendor"`
	CaseVariation bool     `yaml:"case_variation" json:"case_variation"`
	Chunked       bool     `yaml:"chunked" json:"chunked"`
	Multipart     bool     `yaml:"multipart" json:"multipart"`
	SQLComment    string   `yaml:"sql_comment" json:"sql_comment"`
	XSSComment    string   `yaml:"xss_comment" json:"xss_comment"`
	HeaderOrder   []string `yaml:"header_order" json:"header_order"`
}

// StrategySet maps a vendor to its strategy.
type StrategySet struct {
	Strategies map[Vendor]Strategy `yaml:"strategies" json:"strategies"`
}

// Variant is a wrapped payload plus the transport hints needed to send it.
type Variant struct {
	Payload          string   `json:"payload"`
	TransferEncoding string   `json:"transfer_encoding,omitempty"`
	ContentType      string   `json:"content_type,omitempty"`
	HeaderOrder      []string `json:"header_order,omitempty"`
	Applied          []string `json:"applied"`
}

// DefaultStrategies returns a conservative built-in set for every vendor.
func DefaultStrategies() *StrategySet {
	return &StrategySet{Strategies: map[Vendor]Strategy{
		VendorCloudflare: {Vendor: VendorCloudflare, CaseVariation: true, Chunked: true, SQLComment: "/**/", XSSComment: "<!---->", HeaderOrder: []string{"Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding"}},
		VendorAkamai:     {Vendor: VendorAkamai, CaseVariation: true, Multipart: true, SQLComment: "/**/", XSSComment: "<!---->"},
		VendorAWSWAF:     {Vendor: VendorAWSWAF, CaseVariation: true, Chunked: true, SQLComment: "/**/", XSSComment: "<!---->"},
		VendorF5:         {Vendor: VendorF5, CaseVariation: true, Multipart: true, SQLComment: "/**/", XSSComment: "<!---->"},
		VendorModSec:     {Vendor: VendorModSec, CaseVariation: true, Chunked: true, SQLComment: "/**/", XSSComment: "<!---->"},
		VendorImperva:    {Vendor: VendorImperva, CaseVariation: true, Multipart: true, SQLComment: "/**/", XSSComment: "<!---->"},
		VendorSucuri:     {Vendor: VendorSucuri, CaseVariation: true, Chunked: true, SQLComment: "/**/", XSSComment: "<!---->"},
	}}
}

// LoadStrategies reads a YAML strategy file. A missing file returns the built-in
// defaults so a runtime reload never leaves the engine without a table.
func LoadStrategies(path string) (*StrategySet, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultStrategies(), nil
		}
		return nil, fmt.Errorf("evasion: read strategies: %w", err)
	}
	var s StrategySet
	if err := yaml.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("evasion: parse strategies: %w", err)
	}
	if len(s.Strategies) == 0 {
		return DefaultStrategies(), nil
	}
	return &s, nil
}

// For returns the strategy for v, falling back to a case-only default.
func (s *StrategySet) For(v Vendor) Strategy {
	if s != nil {
		if st, ok := s.Strategies[v]; ok {
			return st
		}
	}
	return Strategy{Vendor: v, CaseVariation: true, SQLComment: "/**/", XSSComment: "<!---->"}
}

// Wrap transforms payload according to the strategy. It is deliberately
// syntactic: it changes case, inserts comments, and selects an encoding; it does
// not alter the semantic meaning of the payload.
func (st Strategy) Wrap(payload string) Variant {
	v := Variant{Payload: payload, HeaderOrder: st.HeaderOrder}
	if st.SQLComment != "" && looksSQL(payload) {
		v.Payload = insertSQLComments(v.Payload, st.SQLComment)
		v.Applied = append(v.Applied, "sql_comment")
	}
	if st.XSSComment != "" && looksXSS(payload) {
		v.Payload = insertXSSComments(v.Payload, st.XSSComment)
		v.Applied = append(v.Applied, "xss_comment")
	}
	if st.CaseVariation {
		v.Payload = alternateCase(v.Payload)
		v.Applied = append(v.Applied, "case_variation")
	}
	if st.Chunked {
		v.TransferEncoding = "chunked"
		v.Applied = append(v.Applied, "chunked")
	}
	if st.Multipart {
		v.ContentType = "multipart/form-data; boundary=----lefort" + strings.Repeat("0", 8)
		v.Applied = append(v.Applied, "multipart")
	}
	return v
}

// ApplyToRequest mutates a request with the variant's encoding and header order.
// It never changes the destination.
func (v Variant) ApplyToRequest(req *http.Request) {
	if req == nil {
		return
	}
	if v.TransferEncoding != "" {
		req.TransferEncoding = []string{v.TransferEncoding}
	}
	if v.ContentType != "" {
		req.Header.Set("Content-Type", v.ContentType)
	}
	if len(v.HeaderOrder) > 0 {
		req.Header.Set("X-LEFORT-Header-Order", strings.Join(v.HeaderOrder, ","))
	}
}

func alternateCase(s string) string {
	var b strings.Builder
	upper := true
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			if upper {
				b.WriteString(strings.ToUpper(string(r)))
			} else {
				b.WriteString(strings.ToLower(string(r)))
			}
			upper = !upper
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func looksSQL(s string) bool {
	l := strings.ToLower(s)
	for _, kw := range []string{"select", "union", " or ", " and ", "where", "sleep(", "benchmark("} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

func looksXSS(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "<script") || strings.Contains(l, "onerror") || strings.Contains(l, "onload")
}

func insertSQLComments(s, comment string) string {
	repl := []string{"SELECT", "UNION", "WHERE", "AND", "OR", "FROM", "SLEEP", "BENCHMARK"}
	out := s
	for _, kw := range repl {
		out = strings.ReplaceAll(out, kw, kw+comment)
		out = strings.ReplaceAll(out, strings.ToLower(kw), strings.ToLower(kw)+comment)
	}
	return out
}

func insertXSSComments(s, comment string) string {
	return strings.ReplaceAll(s, "<script", "<script"+comment)
}
