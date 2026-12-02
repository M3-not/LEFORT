// Package dedup is ARTEX's finding deduplication engine. It derives a canonical
// fingerprint per finding (normalized scheme+host+port, path template, finding
// type and affected parameter/template id), detects near-duplicates by
// title/description similarity, and clusters findings, keeping the
// highest-severity instance and recording merge provenance.
package dedup

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Finding is the minimal view the engine needs.
type Finding struct {
	ID         int64
	Scheme     string
	Host       string
	Port       int
	Path       string
	VulnClass  string
	Name       string
	Summary    string
	Param      string
	TemplateID string
	Severity   string
	AssetIDs   []int64
}

// Options controls strictness.
type Options struct {
	PathTemplate        bool    // collapse numeric/UUID/hex path segments
	SimilarityThreshold float64 // 0 = default 0.85
}

// DefaultOptions returns the recommended strictness.
func DefaultOptions() Options { return Options{PathTemplate: true, SimilarityThreshold: 0.85} }

var (
	uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexRe  = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	urlRe  = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)]+`)
)

// Fingerprint returns a stable SHA-256 fingerprint. Two findings that differ
// only in a numeric path segment or query-parameter value collide, which is the
// point: a rehost or a renamed parameter should not create report noise.
func Fingerprint(f Finding, opts Options) string {
	scheme := strings.ToLower(strings.TrimSpace(f.Scheme))
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.Host), "."))
	port := f.Port
	if port == 0 {
		switch scheme {
		case "https":
			port = 443
		case "http":
			port = 80
		}
	}
	path := normalizePath(f.Path, opts.PathTemplate)
	class := normalizeToken(f.VulnClass)
	param := normalizeToken(f.Param)
	if param == "" {
		param = normalizeToken(f.TemplateID)
	}
	raw := strings.Join([]string{
		scheme,
		host,
		strconv.Itoa(port),
		path,
		class,
		param,
	}, "\x00")
	sum := sha256.Sum256([]byte(raw))
	return "dd:" + hex.EncodeToString(sum[:16])
}

func normalizePath(p string, template bool) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.ToLower(p)
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if !template {
		return strings.TrimRight(p, "/")
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case s == "":
			continue
		case isAllDigits(s):
			segs[i] = "{id}"
		case uuidRe.MatchString(s):
			segs[i] = "{uuid}"
		case hexRe.MatchString(s):
			segs[i] = "{hex}"
		}
	}
	return strings.TrimRight(strings.Join(segs, "/"), "/")
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func normalizeToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

// Similar reports whether two findings are near-duplicates by title/description
// token similarity. They must share a vulnerability class to be considered.
func Similar(a, b Finding, threshold float64) bool {
	if threshold <= 0 {
		threshold = 0.85
	}
	if normalizeToken(a.VulnClass) != normalizeToken(b.VulnClass) {
		return false
	}
	ta := tokens(a.Name + " " + a.Summary)
	tb := tokens(b.Name + " " + b.Summary)
	if len(ta) == 0 || len(tb) == 0 {
		return false
	}
	inter := 0
	for k := range ta {
		if _, ok := tb[k]; ok {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return false
	}
	return float64(inter)/float64(union) >= threshold
}

func tokens(s string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, f := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		if len(f) > 1 {
			out[f] = struct{}{}
		}
	}
	return out
}

// Group is one deduplicated group.
type Group struct {
	Fingerprint string    `json:"fingerprint"`
	Keep        Finding   `json:"keep"`
	Members     []Finding `json:"members"`
	MergedIDs   []int64   `json:"merged_ids,omitempty"`
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

func rank(s string) int {
	if r, ok := sevRank[strings.ToLower(strings.TrimSpace(s))]; ok {
		return r
	}
	return 4
}

// Cluster groups findings by fingerprint, then merges near-duplicate clusters
// that share a host and vulnerability class. The kept instance is the
// highest-severity member (ties keep the first seen).
func Cluster(fs []Finding, opts Options) []Group {
	if opts.SimilarityThreshold <= 0 {
		opts.SimilarityThreshold = 0.85
	}
	byFP := map[string]*Group{}
	var order []string
	for _, f := range fs {
		fp := Fingerprint(f, opts)
		c := byFP[fp]
		if c == nil {
			c = &Group{Fingerprint: fp, Keep: f}
			byFP[fp] = c
			order = append(order, fp)
		}
		c.Members = append(c.Members, f)
		if rank(f.Severity) < rank(c.Keep.Severity) {
			c.Keep = f
		}
	}
	// Merge near-duplicate clusters.
	var clusters []*Group
	for _, fp := range order {
		clusters = append(clusters, byFP[fp])
	}
	merged := make([]bool, len(clusters))
	for i := 0; i < len(clusters); i++ {
		if merged[i] {
			continue
		}
		for j := i + 1; j < len(clusters); j++ {
			if merged[j] {
				continue
			}
			a, b := clusters[i], clusters[j]
			if !sameHost(a.Keep, b.Keep) {
				continue
			}
			if !Similar(a.Keep, b.Keep, opts.SimilarityThreshold) {
				continue
			}
			// Merge b into a.
			a.Members = append(a.Members, b.Members...)
			if rank(b.Keep.Severity) < rank(a.Keep.Severity) {
				a.Keep = b.Keep
			}
			merged[j] = true
		}
	}
	var out []Group
	for i, c := range clusters {
		if merged[i] {
			continue
		}
		ids := map[int64]struct{}{}
		for _, m := range c.Members {
			if m.ID > 0 {
				ids[m.ID] = struct{}{}
			}
		}
		for id := range ids {
			if id != c.Keep.ID {
				c.MergedIDs = append(c.MergedIDs, id)
			}
		}
		sort.Slice(c.MergedIDs, func(x, y int) bool { return c.MergedIDs[x] < c.MergedIDs[y] })
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint < out[j].Fingerprint })
	return out
}

func sameHost(a, b Finding) bool {
	return strings.EqualFold(strings.TrimSuffix(a.Host, "."), strings.TrimSuffix(b.Host, "."))
}

// FromDBFinding builds a Finding from a stored finding, extracting the first URL
// it names for the scheme/host/port/path axes.
func FromDBFinding(f *db.DBFinding) Finding {
	if f == nil {
		return Finding{}
	}
	out := Finding{
		ID:        f.ID,
		VulnClass: f.VulnClass,
		Name:      f.Name,
		Summary:   f.Summary,
		Severity:  f.Severity,
		AssetIDs:  f.AssetIDs,
	}
	corpus := f.Name + "\n" + f.Summary + "\n" + f.Evidence
	if raw := urlRe.FindString(corpus); raw != "" {
		raw = strings.TrimRight(raw, ".,;:!?)")
		if u, err := url.Parse(raw); err == nil {
			out.Scheme = u.Scheme
			out.Host = u.Hostname()
			if p := u.Port(); p != "" {
				out.Port, _ = strconv.Atoi(p)
			}
			out.Path = u.Path
		}
	}
	return out
}
