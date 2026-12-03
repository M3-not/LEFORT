-- Intelligence layer: per-finding CVE / CVSS / CWE / ATT&CK enrichment.
--
-- A separate 1:1 table rather than columns on findings: enrichment is derived
-- data that can be recomputed, refreshed or discarded without touching the
-- finding record itself, and the findings list queries (findingSelectCols) stay
-- unchanged. One row per finding, replaced on every re-enrichment.
--
-- state records provenance, not confidence: 'enriched' means the CVSS/CWE came
-- from NVD, 'heuristic' means LEFORT's local scorer produced them, and
-- 'unenriched' means nothing could be scored. nvd_status keeps "no CVE for this
-- finding" (no-cve / not-found) apart from "the lookup failed" (error /
-- offline), so a report never presents a failed lookup as an absence of risk.
CREATE TABLE IF NOT EXISTS finding_enrichment (
    finding_id        BIGINT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    cve_id            TEXT NOT NULL DEFAULT '',
    cvss_score        DOUBLE PRECISION NOT NULL DEFAULT 0,
    cvss_vector       TEXT NOT NULL DEFAULT '',
    severity_label    TEXT NOT NULL DEFAULT '',
    cwe_id            TEXT NOT NULL DEFAULT '',
    attack_tactic     TEXT NOT NULL DEFAULT '',
    attack_tactic_id  TEXT NOT NULL DEFAULT '',
    attack_technique  TEXT NOT NULL DEFAULT '',
    attack_technique_id TEXT NOT NULL DEFAULT '',
    kill_chain_stage  TEXT NOT NULL DEFAULT '',
    confidence        TEXT NOT NULL DEFAULT '',
    state             TEXT NOT NULL DEFAULT '',
    nvd_status        TEXT NOT NULL DEFAULT '',
    description       TEXT NOT NULL DEFAULT '',
    note              TEXT NOT NULL DEFAULT '',
    enriched_at       TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_enrichment_cve ON finding_enrichment(cve_id) WHERE cve_id <> '';
CREATE INDEX IF NOT EXISTS idx_finding_enrichment_state ON finding_enrichment(state);
