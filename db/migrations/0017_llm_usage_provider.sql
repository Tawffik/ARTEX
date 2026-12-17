-- 0017: the provider dimension on the metering ledger.
--
-- One row per completion call now records which provider served it, on every
-- path: a direct call with a pinned model id and a gateway call alike. A model
-- id is not unique across providers (the same pinned id can be served by more
-- than one of them), so token spend cannot be sliced by provider, or a direct
-- call told apart from a gateway call, without this column.
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS provider TEXT;

CREATE INDEX IF NOT EXISTS idx_llm_usage_provider ON llm_usage(provider, model);
