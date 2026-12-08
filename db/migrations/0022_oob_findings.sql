-- Out-of-band callback findings.
--
-- A registered OOB callback token that receives a hit is auto-surfaced as a
-- candidate (pending) finding. source='oob' marks its origin; oob_token is the
-- correlation token, unique per finding so repeated callbacks append evidence
-- instead of creating duplicate findings.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS oob_token TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_oob_token
    ON findings(oob_token) WHERE oob_token <> '';
