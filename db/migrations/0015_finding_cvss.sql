-- Item 2: severity is arithmetic, not an adjective.
--
-- findings.severity was, and stays, the column every list and export reads. What changes is where
-- its value comes from: the eight CVSS v3.1 base metrics of the finding's vector, scored by
-- scripts/cvss.py in the estate gate, and the band of that score. The three columns are stored
-- together because a score without its vector cannot be re-checked, and a band without its score is
-- the adjective this replaces.
--
-- cvss_score keeps one decimal (NUMERIC(3,1)): that is CVSS's own precision, and a wider column
-- would invite a number no vector produces.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_vector TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_score  NUMERIC(3,1);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_band   TEXT NOT NULL DEFAULT '';
-- A band is one of five words or empty (not assessed). No CHECK on severity, as before: old rows
-- carry values a CHECK cannot backfill, and the server-side whitelist still validates writes.
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_cvss_band_check;
ALTER TABLE findings ADD CONSTRAINT findings_cvss_band_check
    CHECK (cvss_band IN ('', 'none', 'low', 'medium', 'high', 'critical'));
