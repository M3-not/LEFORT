package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultNVDBaseURL is the NVD 2.0 API root.
const DefaultNVDBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// NVD's published rate limits: 5 requests per rolling 30 seconds without an
// API key, 50 with one. The client spaces requests to stay under either.
const (
	nvdIntervalNoKey = 6 * time.Second
	nvdIntervalKey   = 600 * time.Millisecond
)

// CVERecord is the subset of an NVD CVE record LEFORT uses.
type CVERecord struct {
	ID          string
	Description string
	CVSSScore   float64
	CVSSVector  string
	Severity    string // CRITICAL / HIGH / MEDIUM / LOW / NONE, lowercased
	CWE         string // bare id, e.g. "89"
	Published   string
}

// NVDClient queries the NVD 2.0 API. It is safe for concurrent use: requests
// are serialized by an internal mutex so the rate limit holds across goroutines.
type NVDClient struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
	// MinInterval overrides the spacing between requests. Zero means the
	// published limit for the configured key (6s without one, 600ms with).
	// Tests set it to zero-cost so they do not sleep.
	MinInterval time.Duration

	mu       sync.Mutex
	lastCall time.Time
}

// NewNVDClient returns a client with a sane timeout. apiKey may be empty.
func NewNVDClient(apiKey string) *NVDClient {
	return &NVDClient{
		BaseURL: DefaultNVDBaseURL,
		APIKey:  apiKey,
		HTTP:    &http.Client{Timeout: 20 * time.Second},
	}
}

// nvdResponse is the NVD 2.0 envelope.
type nvdResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V31 []nvdMetric `json:"cvssMetricV31"`
				V30 []nvdMetric `json:"cvssMetricV30"`
				V2  []nvdMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdMetric struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

// LookupCVE fetches one CVE by id. found is false when NVD does not know it.
func (c *NVDClient) LookupCVE(ctx context.Context, cveID string) (rec CVERecord, found bool, err error) {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if !strings.HasPrefix(cveID, "CVE-") {
		return CVERecord{}, false, fmt.Errorf("nvd: %q is not a CVE id", cveID)
	}
	q := url.Values{"cveId": {cveID}}
	body, err := c.get(ctx, q)
	if err != nil {
		return CVERecord{}, false, err
	}
	recs, err := parseNVD(body)
	if err != nil {
		return CVERecord{}, false, err
	}
	if len(recs) == 0 {
		return CVERecord{}, false, nil
	}
	return recs[0], true, nil
}

// SearchKeyword searches NVD's keyword index. Results are returned most
// severe first; an empty result is not an error.
func (c *NVDClient) SearchKeyword(ctx context.Context, keyword string) ([]CVERecord, error) {
	keyword = strings.TrimSpace(keyword)
	if keyword == "" {
		return nil, nil
	}
	q := url.Values{"keywordSearch": {keyword}, "resultsPerPage": {"20"}}
	body, err := c.get(ctx, q)
	if err != nil {
		return nil, err
	}
	return parseNVD(body)
}

// SearchCPE searches by CPE 2.3 name (virtualMatchString), which is how a
// service banner becomes a set of candidate CVEs.
func (c *NVDClient) SearchCPE(ctx context.Context, cpe string) ([]CVERecord, error) {
	cpe = strings.TrimSpace(cpe)
	if cpe == "" {
		return nil, nil
	}
	q := url.Values{"virtualMatchString": {cpe}, "resultsPerPage": {"20"}}
	body, err := c.get(ctx, q)
	if err != nil {
		return nil, err
	}
	return parseNVD(body)
}

// get performs one rate-limited request and returns the raw body.
func (c *NVDClient) get(ctx context.Context, q url.Values) ([]byte, error) {
	interval := nvdIntervalNoKey
	if c.APIKey != "" {
		interval = nvdIntervalKey
	}
	if c.MinInterval > 0 {
		interval = c.MinInterval
	}
	c.mu.Lock()
	if wait := interval - time.Since(c.lastCall); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			c.mu.Unlock()
			return nil, ctx.Err()
		}
	}
	c.lastCall = time.Now()
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.APIKey != "" {
		req.Header.Set("apiKey", c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nvd: request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("nvd: read: %w", err)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("nvd: rate limited (HTTP 429)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nvd: HTTP %d", resp.StatusCode)
	}
	return body, nil
}

// parseNVD converts an NVD 2.0 response body into records, preferring CVSS
// v3.1 over v3.0 over v2.
func parseNVD(body []byte) ([]CVERecord, error) {
	var resp nvdResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("nvd: parse: %w", err)
	}
	out := make([]CVERecord, 0, len(resp.Vulnerabilities))
	for _, v := range resp.Vulnerabilities {
		c := v.CVE
		rec := CVERecord{ID: c.ID, Published: c.Published}
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				rec.Description = d.Value
				break
			}
		}
		for _, set := range [][]nvdMetric{c.Metrics.V31, c.Metrics.V30, c.Metrics.V2} {
			if len(set) == 0 {
				continue
			}
			rec.CVSSScore = set[0].CVSSData.BaseScore
			rec.CVSSVector = set[0].CVSSData.VectorString
			rec.Severity = strings.ToLower(set[0].CVSSData.BaseSeverity)
			if rec.Severity == "" {
				rec.Severity = SeverityLabel(rec.CVSSScore)
			}
			break
		}
		for _, w := range c.Weaknesses {
			for _, d := range w.Description {
				if id := CWEID(d.Value); id != "" {
					rec.CWE = id
					break
				}
			}
			if rec.CWE != "" {
				break
			}
		}
		out = append(out, rec)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CVSSScore > out[j].CVSSScore })
	return out, nil
}

// BestMatch picks the most severe record that has a score, for keyword and
// CPE searches where NVD returns many candidates.
func BestMatch(recs []CVERecord) (CVERecord, bool) {
	best := CVERecord{}
	found := false
	for _, r := range recs {
		if r.CVSSScore <= 0 {
			continue
		}
		if !found || r.CVSSScore > best.CVSSScore {
			best, found = r, true
		}
	}
	return best, found
}

// FormatCPE builds a CPE 2.3 name from vendor/product/version, escaping the
// characters CPE forbids. An empty version becomes the wildcard "*".
func FormatCPE(part, vendor, product, version string) string {
	if part == "" {
		part = "a"
	}
	ver := "*"
	if version != "" {
		ver = cpeEscape(version)
	}
	return "cpe:2.3:" + part + ":" + cpeEscape(vendor) + ":" + cpeEscape(product) + ":" + ver + ":*:*:*:*:*:*:*"
}

func cpeEscape(s string) string {
	if s == "" {
		return "*"
	}
	var b strings.Builder
	for _, r := range s {
		switch r {
		case ':', '/', '?', '*', '!', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// FormatScoreString is a small helper for JSON payloads.
func FormatScoreString(score float64) string { return strconv.FormatFloat(score, 'f', 1, 64) }

// marshalSingleRecord encodes one record in the NVD 2.0 envelope, so the cache
// stores exactly the shape the API returns and parseNVD stays the only decoder.
func marshalSingleRecord(rec CVERecord) []byte {
	cve := map[string]any{
		"id":        rec.ID,
		"published": rec.Published,
		"descriptions": []any{
			map[string]any{"lang": "en", "value": rec.Description},
		},
	}
	if rec.CVSSScore > 0 || rec.CVSSVector != "" {
		cve["metrics"] = map[string]any{
			"cvssMetricV31": []any{map[string]any{
				"cvssData": map[string]any{
					"baseScore":    rec.CVSSScore,
					"baseSeverity": strings.ToUpper(rec.Severity),
					"vectorString": rec.CVSSVector,
				},
			}},
		}
	}
	if rec.CWE != "" {
		cve["weaknesses"] = []any{map[string]any{
			"description": []any{map[string]any{"lang": "en", "value": "CWE-" + rec.CWE}},
		}}
	}
	b, _ := json.Marshal(map[string]any{
		"vulnerabilities": []any{map[string]any{"cve": cve}},
	})
	return b
}
