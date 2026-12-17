-- 0018: which role a call served, and whether the fallback family served it.
--
-- The role split routes planner/analysis work to one model family and volume work
-- to another, with each falling back to the other on failure or rate limit. Two
-- columns make that visible in the ledger: the role the call was for, and whether
-- the fallback family answered. Without them "how often do we fall back" is a
-- guess.
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS role TEXT;
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS fallback BOOLEAN;

CREATE INDEX IF NOT EXISTS idx_llm_usage_role ON llm_usage(role, fallback);
