package intel

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Enrichment states. A finding is never silently marked as fully enriched
// when the data came from the heuristic scorer.
const (
	StateEnriched   = "enriched"   // CVSS/CWE came from NVD
	StateHeuristic  = "heuristic"  // CVSS came from the local heuristic scorer
	StateUnenriched = "unenriched" // nothing could be scored
)

// NVD lookup outcomes, recorded so an operator can tell "no CVE for this
// finding" apart from "the lookup failed".
const (
	NVDOK       = "ok"
	NVDNotFound = "not-found"
	NVDNoCVE    = "no-cve"
	NVDOffline  = "offline"
	NVDError    = "error"
)

// FindingInput is the finding data the enricher needs. It mirrors the fields
// LEFORT records; CVE, CPE and Keyword are optional operator hints.
type FindingInput struct {
	ID        int64
	VulnClass string
	Name      string
	Summary   string
	Evidence  string
	CVE       string // explicit CVE id, when the finding already names one
	CPE       string // CPE 2.3 name for a service/component finding
	Keyword   string // free-text NVD keyword, e.g. "apache log4j 2.14"
}

// Enrichment is everything the intelligence layer attaches to a finding.
type Enrichment struct {
	CVEID             string    `json:"cve_id,omitempty"`
	CVSSScore         float64   `json:"cvss_score"`
	CVSSVector        string    `json:"cvss_vector,omitempty"`
	Severity          string    `json:"severity,omitempty"`
	CWE               string    `json:"cwe,omitempty"`
	AttackTactic      string    `json:"attack_tactic,omitempty"`
	AttackTacticID    string    `json:"attack_tactic_id,omitempty"`
	AttackTechnique   string    `json:"attack_technique,omitempty"`
	AttackTechniqueID string    `json:"attack_technique_id,omitempty"`
	KillChainStage    string    `json:"kill_chain_stage,omitempty"`
	Confidence        string    `json:"confidence,omitempty"`
	State             string    `json:"state"`                 // enriched | heuristic | unenriched
	NVDStatus         string    `json:"nvd_status"`            // ok | not-found | no-cve | offline | error
	Description       string    `json:"description,omitempty"` // NVD description, when available
	Note              string    `json:"note,omitempty"`
	EnrichedAt        time.Time `json:"enriched_at"`
	// PoCReferences are public proof-of-concept links for the finding's CVE.
	// They are references only; LEFORT never downloads or executes PoC code.
	PoCReferences []PoCReference `json:"poc_references,omitempty"`
}

// Enricher combines NVD lookups, the local cache and the offline scorers.
type Enricher struct {
	Client  *NVDClient // nil = offline
	Cache   *Cache     // nil = no cache
	MaxAge  time.Duration
	Timeout time.Duration
	// PoC optionally maps the finding's CVE to public PoC references. A nil
	// mapper simply leaves PoCReferences empty.
	PoC *PoCMapper
}

// DefaultCacheMaxAge is how long an NVD answer is considered fresh. CVE
// records change rarely (a rescore, a new reference), so a week is plenty.
const DefaultCacheMaxAge = 7 * 24 * time.Hour

// NewEnricher builds an enricher. apiKey may be empty; cachePath may be empty
// for an in-memory cache. offline disables all network access.
func NewEnricher(apiKey, cachePath string, offline bool) (*Enricher, error) {
	e := &Enricher{MaxAge: DefaultCacheMaxAge, Timeout: 30 * time.Second}
	if !offline {
		e.Client = NewNVDClient(apiKey)
	}
	c, err := OpenCache(cachePath)
	if err != nil {
		return nil, err
	}
	e.Cache = c
	return e, nil
}

// Close releases the cache.
func (e *Enricher) Close() error {
	if e == nil {
		return nil
	}
	return e.Cache.Close()
}

// Enrich attaches CVE, CVSS, CWE and ATT&CK data to one finding. It never
// returns an error: a failure to reach NVD is recorded in the result, because
// one unreachable lookup must not abort a report over a hundred findings.
func (e *Enricher) Enrich(ctx context.Context, in FindingInput) Enrichment {
	out := Enrichment{EnrichedAt: time.Now().UTC(), NVDStatus: NVDNoCVE}

	// ATT&CK mapping is offline and always available.
	am := MapAttack(in.VulnClass, in.Name, in.Summary, in.Evidence)
	out.AttackTactic = am.Tactic
	out.AttackTacticID = am.TacticID
	out.AttackTechnique = am.Technique
	out.AttackTechniqueID = am.TechniqueID
	out.KillChainStage = am.Stage

	// CWE: NVD's answer wins, then the local class table.
	out.CWE = InferCWE(in.VulnClass, in.Name, in.Summary)

	if rec, status := e.lookup(ctx, in); status == NVDOK {
		out.NVDStatus = NVDOK
		out.CVEID = rec.ID
		out.Description = rec.Description
		if rec.CWE != "" {
			out.CWE = rec.CWE
		}
		if rec.CVSSScore > 0 {
			out.CVSSScore = rec.CVSSScore
			out.CVSSVector = rec.CVSSVector
			out.Severity = rec.Severity
			if out.Severity == "" {
				out.Severity = SeverityLabel(rec.CVSSScore)
			}
			out.Confidence = ConfidenceHigh
			out.State = StateEnriched
			out.Note = "CVSS and CWE from NVD"
			out.PoCReferences = e.pocRefs(ctx, out.CVEID)
			return out
		}
		out.Note = "NVD record has no CVSS v3 score; scored heuristically"
	} else {
		out.NVDStatus = status
		switch status {
		case NVDOffline:
			out.Note = "offline: NVD not queried"
		case NVDNotFound:
			out.Note = "NVD has no record for " + strings.ToUpper(strings.TrimSpace(in.CVE))
		case NVDError:
			out.Note = "NVD lookup failed; scored heuristically"
		}
	}
	out.PoCReferences = e.pocRefs(ctx, firstNonEmpty(out.CVEID, in.CVE))

	score := ScoreFinding(in.VulnClass, in.Name, in.Summary, in.Evidence)
	out.CVSSScore = score.BaseScore
	out.CVSSVector = score.VectorStr
	out.Severity = score.Severity
	out.Confidence = score.Confidence
	if score.BaseScore > 0 {
		out.State = StateHeuristic
		if out.Note == "" {
			out.Note = score.Rationale
		}
	} else {
		out.State = StateUnenriched
		if out.Note == "" {
			out.Note = "no CVSS signal in the finding text"
		}
	}
	return out
}

// pocRefs looks up public PoC references for cve when a mapper is configured.
func (e *Enricher) pocRefs(ctx context.Context, cve string) []PoCReference {
	if e == nil || e.PoC == nil {
		return nil
	}
	return e.PoC.Lookup(ctx, cve)
}

// lookup resolves a finding to an NVD record, consulting the cache first.
func (e *Enricher) lookup(ctx context.Context, in FindingInput) (CVERecord, string) {
	cve := strings.ToUpper(strings.TrimSpace(in.CVE))
	keyword := strings.TrimSpace(in.Keyword)
	cpe := strings.TrimSpace(in.CPE)
	if cve == "" && keyword == "" && cpe == "" {
		return CVERecord{}, NVDNoCVE
	}
	if e == nil || e.Client == nil {
		// Offline: a cached answer is still valid.
		if rec, ok := e.cached(ctx, cacheKey(in)); ok {
			return rec, NVDOK
		}
		return CVERecord{}, NVDOffline
	}

	key := cacheKey(in)
	if rec, ok := e.cached(ctx, key); ok {
		return rec, NVDOK
	}

	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		recs []CVERecord
		err  error
	)
	switch {
	case cve != "":
		var rec CVERecord
		var found bool
		rec, found, err = e.Client.LookupCVE(reqCtx, cve)
		if err == nil && !found {
			return CVERecord{}, NVDNotFound
		}
		if err == nil {
			recs = []CVERecord{rec}
		}
	case cpe != "":
		recs, err = e.Client.SearchCPE(reqCtx, cpe)
	default:
		recs, err = e.Client.SearchKeyword(reqCtx, keyword)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return CVERecord{}, NVDError
		}
		return CVERecord{}, NVDError
	}
	best, ok := BestMatch(recs)
	if !ok {
		if cve != "" {
			return CVERecord{}, NVDNotFound
		}
		return CVERecord{}, NVDNotFound
	}
	e.store(ctx, key, best)
	return best, NVDOK
}

// cacheKey is the lookup identity, so a keyword search and a CVE lookup for
// the same finding never collide.
func cacheKey(in FindingInput) string {
	if cve := strings.ToUpper(strings.TrimSpace(in.CVE)); cve != "" {
		return "cve:" + cve
	}
	if cpe := strings.TrimSpace(in.CPE); cpe != "" {
		return "cpe:" + cpe
	}
	return "kw:" + strings.ToLower(strings.TrimSpace(in.Keyword))
}

// cached returns a stored record. A stale row is accepted when the network is
// unavailable, which is the whole point of an offline cache.
func (e *Enricher) cached(ctx context.Context, key string) (CVERecord, bool) {
	if e == nil || e.Cache == nil || key == "" {
		return CVERecord{}, false
	}
	body, stale, ok, err := e.Cache.Get(ctx, key, e.MaxAge)
	if err != nil || !ok {
		return CVERecord{}, false
	}
	if stale && e.Client != nil {
		return CVERecord{}, false // online: refresh instead of trusting an old row
	}
	recs, err := parseNVD(body)
	if err != nil || len(recs) == 0 {
		return CVERecord{}, false
	}
	return recs[0], true
}

// store writes a record back in the NVD envelope shape, so the cache format
// is exactly what the API returns and parseNVD stays the only decoder.
func (e *Enricher) store(ctx context.Context, key string, rec CVERecord) {
	if e == nil || e.Cache == nil || key == "" {
		return
	}
	body := marshalSingleRecord(rec)
	_ = e.Cache.Put(ctx, key, body)
}

// SeverityRank orders severities for report sorting; lower is more severe.
func SeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	}
	return 4
}
