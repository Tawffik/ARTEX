-- A rig verdict is the one tool result the ledger must be able to carry: a
-- capability the system cannot see is a capability nobody can trust.
-- verdict: the result's own verdict word when it has one (PROVEN / NOT-PROVEN /
--          NOT-MEASURED for a rig), NULL for ordinary tools.
-- artefact_path: where the result put its evidence, when it names one.
ALTER TABLE tool_usage ADD COLUMN IF NOT EXISTS verdict text;
ALTER TABLE tool_usage ADD COLUMN IF NOT EXISTS artefact_path text;
