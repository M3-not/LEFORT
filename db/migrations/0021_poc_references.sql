-- Public proof-of-concept references attached to a finding's CVE.
--
-- Reference links and metadata only: LEFORT never downloads or executes PoC
-- code. The column is additive, so a deployment that never runs the PoC mapper
-- keeps an empty array and renders exactly as before.
ALTER TABLE finding_enrichment
    ADD COLUMN IF NOT EXISTS poc_refs JSONB NOT NULL DEFAULT '[]'::jsonb;
