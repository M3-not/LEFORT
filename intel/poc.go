package intel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/M3-not/marvia/egress"
)

// PoCReference is one public proof-of-concept reference attached to a CVE. It
// is metadata and a link only: LEFORT never downloads or executes PoC code.
type PoCReference struct {
	Source      string `json:"source"` // github-advisory | github-poc | exploitdb | local
	URL         string `json:"url"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
}

var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// PoCMapper looks up public PoC references for a CVE. Network access is
// optional: cached and local-index answers always work, and the ExploitDB
// search link is always produced.
type PoCMapper struct {
	Client         *http.Client
	Cache          *Cache
	MaxAge         time.Duration
	LocalIndexPath string
	Offline        bool
}

// NewPoCMapper builds a mapper whose HTTP client is governed by the egress
// layer and paced like every other outbound request.
func NewPoCMapper(cache *Cache) *PoCMapper {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	return &PoCMapper{
		Client: &http.Client{Transport: egress.Dynamic("intel-poc", tr), Timeout: 20 * time.Second},
		Cache:  cache,
		MaxAge: 7 * 24 * time.Hour,
	}
}

// Lookup returns PoC references for cve. It never returns an error: a failed
// provider is skipped so one unavailable API cannot abort enrichment.
func (m *PoCMapper) Lookup(ctx context.Context, cve string) []PoCReference {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if !cveIDPattern.MatchString(cve) {
		return nil
	}
	if refs, ok := m.cached(ctx, cve); ok {
		return refs
	}
	seen := map[string]struct{}{}
	var out []PoCReference
	add := func(r PoCReference) {
		if r.URL == "" {
			return
		}
		if _, ok := seen[r.URL]; ok {
			return
		}
		seen[r.URL] = struct{}{}
		out = append(out, r)
	}

	for _, r := range m.localIndex(cve) {
		add(r)
	}
	if !m.Offline && m.Client != nil {
		for _, r := range m.githubAdvisories(ctx, cve) {
			add(r)
		}
		for _, r := range m.nomiSec(ctx, cve) {
			add(r)
		}
	}
	// ExploitDB has no stable public JSON API; a search link is a reference
	// only and is always safe to include.
	add(PoCReference{
		Source: "exploitdb",
		URL:    "https://www.exploit-db.com/search?cve=" + url.QueryEscape(strings.TrimPrefix(cve, "CVE-")),
		Title:  "ExploitDB search for " + cve,
	})
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].URL < out[j].URL
	})
	m.store(ctx, cve, out)
	return out
}

func (m *PoCMapper) cached(ctx context.Context, cve string) ([]PoCReference, bool) {
	if m == nil || m.Cache == nil {
		return nil, false
	}
	body, stale, ok, err := m.Cache.Get(ctx, "poc:"+cve, m.MaxAge)
	if err != nil || !ok {
		return nil, false
	}
	if stale && !m.Offline && m.Client != nil {
		return nil, false
	}
	var refs []PoCReference
	if json.Unmarshal(body, &refs) != nil {
		return nil, false
	}
	return refs, true
}

func (m *PoCMapper) store(ctx context.Context, cve string, refs []PoCReference) {
	if m == nil || m.Cache == nil {
		return
	}
	body, err := json.Marshal(refs)
	if err != nil {
		return
	}
	_ = m.Cache.Put(ctx, "poc:"+cve, body)
}

func (m *PoCMapper) localIndex(cve string) []PoCReference {
	if m == nil || m.LocalIndexPath == "" {
		return nil
	}
	raw, err := os.ReadFile(m.LocalIndexPath)
	if err != nil {
		return nil
	}
	var index map[string][]PoCReference
	if json.Unmarshal(raw, &index) != nil {
		return nil
	}
	for i := range index[cve] {
		if index[cve][i].Source == "" {
			index[cve][i].Source = "local"
		}
	}
	return index[cve]
}

func (m *PoCMapper) getJSON(ctx context.Context, rawURL string, out any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "application/vnd.github+json, application/json")
	req.Header.Set("User-Agent", "LEFORT-intel/1.0")
	resp, err := m.Client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return false
	}
	return json.Unmarshal(body, out) == nil
}

func (m *PoCMapper) githubAdvisories(ctx context.Context, cve string) []PoCReference {
	var advisories []struct {
		GHSAID     string `json:"ghsa_id"`
		HTMLURL    string `json:"html_url"`
		Summary    string `json:"summary"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	}
	u := "https://api.github.com/advisories?cve_id=" + url.QueryEscape(cve)
	if !m.getJSON(ctx, u, &advisories) {
		return nil
	}
	var out []PoCReference
	for _, a := range advisories {
		out = append(out, PoCReference{Source: "github-advisory", URL: a.HTMLURL, Title: a.Summary})
		for _, r := range a.References {
			if strings.Contains(r.URL, "github.com") {
				out = append(out, PoCReference{Source: "github-advisory", URL: r.URL})
			}
		}
	}
	return out
}

func (m *PoCMapper) nomiSec(ctx context.Context, cve string) []PoCReference {
	year := cve[4:8]
	u := fmt.Sprintf("https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/%s/%s.json", year, cve)
	var entries []struct {
		HTMLURL     string `json:"html_url"`
		Description string `json:"description"`
	}
	if !m.getJSON(ctx, u, &entries) {
		return nil
	}
	var out []PoCReference
	for _, e := range entries {
		out = append(out, PoCReference{Source: "github-poc", URL: e.HTMLURL, Description: e.Description})
	}
	return out
}
