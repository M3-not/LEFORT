package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PoCRef is one public proof-of-concept reference. It is a link and metadata
// only; LEFORT never downloads or executes PoC code.
type PoCRef struct {
	Source      string `json:"source"`
	URL         string `json:"url"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
}

// FindingEnrichment is the intelligence layer's view of one finding: its CVE,
// CVSS v3.1 score, CWE and MITRE ATT&CK classification. It lives in its own
// table (finding_enrichment) because it is derived data that can be recomputed
// without touching the finding record.
//
// State is provenance, not confidence: "enriched" (from NVD), "heuristic"
// (LEFORT's local scorer) or "unenriched" (nothing could be scored). NVDStatus
// separates "no CVE for this finding" from "the lookup failed", so a report
// never presents a failed lookup as an absence of risk.
type FindingEnrichment struct {
	FindingID         int64
	CVEID             string
	CVSSScore         float64
	CVSSVector        string
	Severity          string
	CWE               string
	AttackTactic      string
	AttackTacticID    string
	AttackTechnique   string
	AttackTechniqueID string
	KillChainStage    string
	Confidence        string
	State             string
	NVDStatus         string
	Description       string
	Note              string
	EnrichedAt        time.Time
	PoCReferences     []PoCRef
}

// UpsertFindingEnrichment writes (or replaces) one finding's enrichment. A
// finding id that does not exist is an error, so a stale id cannot create an
// orphan row.
func (d *DB) UpsertFindingEnrichment(ctx context.Context, e FindingEnrichment) error {
	if e.FindingID <= 0 {
		return fmt.Errorf("finding enrichment: finding id is required")
	}
	var enrichedAt any
	if !e.EnrichedAt.IsZero() {
		enrichedAt = e.EnrichedAt
	}
	pocRefs, err := json.Marshal(e.PoCReferences)
	if err != nil {
		return fmt.Errorf("finding enrichment: marshal poc refs: %w", err)
	}
	if e.PoCReferences == nil {
		pocRefs = []byte("[]")
	}
	_, err = d.ExecContext(ctx, `
		INSERT INTO finding_enrichment (
			finding_id, cve_id, cvss_score, cvss_vector, severity_label, cwe_id,
			attack_tactic, attack_tactic_id, attack_technique, attack_technique_id,
			kill_chain_stage, confidence, state, nvd_status, description, note, enriched_at, poc_refs, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,now())
		ON CONFLICT (finding_id) DO UPDATE SET
			cve_id = excluded.cve_id,
			cvss_score = excluded.cvss_score,
			cvss_vector = excluded.cvss_vector,
			severity_label = excluded.severity_label,
			cwe_id = excluded.cwe_id,
			attack_tactic = excluded.attack_tactic,
			attack_tactic_id = excluded.attack_tactic_id,
			attack_technique = excluded.attack_technique,
			attack_technique_id = excluded.attack_technique_id,
			kill_chain_stage = excluded.kill_chain_stage,
			confidence = excluded.confidence,
			state = excluded.state,
			nvd_status = excluded.nvd_status,
			description = excluded.description,
			note = excluded.note,
			enriched_at = excluded.enriched_at,
			poc_refs = excluded.poc_refs,
			updated_at = now()`,
		e.FindingID, e.CVEID, e.CVSSScore, e.CVSSVector, e.Severity, e.CWE,
		e.AttackTactic, e.AttackTacticID, e.AttackTechnique, e.AttackTechniqueID,
		e.KillChainStage, e.Confidence, e.State, e.NVDStatus, e.Description, e.Note, enrichedAt, pocRefs)
	return err
}

const findingEnrichmentCols = `finding_id, cve_id, cvss_score, cvss_vector, severity_label, cwe_id,
	attack_tactic, attack_tactic_id, attack_technique, attack_technique_id, kill_chain_stage,
	confidence, state, nvd_status, description, note, enriched_at, poc_refs`

// FindingEnrichmentByIDs returns the enrichment rows for the given findings,
// keyed by finding id. Missing rows are simply absent from the map: a finding
// that was never enriched is not the same as one whose lookup failed.
func (d *DB) FindingEnrichmentByIDs(ctx context.Context, ids []int64) (map[int64]FindingEnrichment, error) {
	out := make(map[int64]FindingEnrichment, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		ph[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	rows, err := d.QueryContext(ctx, `SELECT `+findingEnrichmentCols+`
		FROM finding_enrichment WHERE finding_id IN (`+strings.Join(ph, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e FindingEnrichment
		var enrichedAt *time.Time
		var pocRefs []byte
		if err := rows.Scan(&e.FindingID, &e.CVEID, &e.CVSSScore, &e.CVSSVector, &e.Severity, &e.CWE,
			&e.AttackTactic, &e.AttackTacticID, &e.AttackTechnique, &e.AttackTechniqueID, &e.KillChainStage,
			&e.Confidence, &e.State, &e.NVDStatus, &e.Description, &e.Note, &enrichedAt, &pocRefs); err != nil {
			return nil, err
		}
		if enrichedAt != nil {
			e.EnrichedAt = *enrichedAt
		}
		if len(pocRefs) > 0 {
			_ = json.Unmarshal(pocRefs, &e.PoCReferences)
		}
		out[e.FindingID] = e
	}
	return out, rows.Err()
}

// ListFindingsNeedingEnrichment returns findings that have no enrichment row
// yet, newest first, capped at limit.
func (d *DB) ListFindingsNeedingEnrichment(ctx context.Context, limit int) ([]*DBFinding, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		LEFT JOIN finding_enrichment e ON e.finding_id = f.id
		WHERE e.finding_id IS NULL
		ORDER BY f.created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}
