# Decisions

Durable decisions, with the evidence that settled them. Read before changing
anything these touch.

## D1 - Provider calls go direct with a pinned model id. The gateway is the fallback. `auto` is never used.

Decided 17 Dec 2026, after the first end-to-end gateway proof (run 49963546309).

Evidence:

- The gateway answered a real completion: `gemini-3.1-flash-lite-preview`,
  served by platform `google`, via the unified API key. The chain works.
- Its catalog is fixed and upstream. `/v1/models` returned 40 ids, all bare
  short names (`glm-5.1`, `deepseek-v4-flash`, `deepseek-v4-pro`,
  `gemini-3.5-flash`, `gpt-oss-120b`, ...). Provider-prefixed forms are
  rejected: every `platform/model` request 404s with
  `Model 'X' is not in the catalog`.
- Of the four models the owner asked for - GLM 5.4 Flash, GLM 5.3 Flash,
  DeepSeek V4.1 Flash, DeepSeek V4 Flash - the catalog carries exactly one:
  `deepseek-v4-flash`. There is no `deepseek-v4.1-flash`, no `glm-5.4-flash`,
  no `glm-5.3-flash`.

Consequence: the pool calls each provider directly with the model id the
provider itself publishes, pinned per key. The gateway stays as a fallback for
whatever its catalog does carry. Nothing routes on `auto`.

On `auto`, state it this way and no other: `auto` picks whatever is cheapest to
answer, so it is never pinned. In our run it chose `gemini-3.1-flash-lite-preview`
on platform `google`; the ARTEX lane observed it choose a small guard model in
its own run. The specific name is not the finding; the absence of a guarantee is.

## D2 - One provenance row per LLM call, whichever path served it.

Every call records the provider and the pinned model id, whether it went direct
or through the gateway. Same row shape, one insert point.

Where that is today:

- Insert point: `db.InsertLLMUsage` (`db/llm_usage.go:57`, the INSERT at
  `db/llm_usage.go:63`). Callers: `llmrec/llmrec.go:352` and tests.
- Row shape today: `llm_usage(id, ts, task_id, exploration_id, worker, model,
  profile_name, latency_ms, input_tokens, output_tokens, cache_read,
  cache_write, status)` - migration `db/migrations/0002_llm_usage.sql`.
- Gap: there is no `provider` column. `model` exists; the provider does not.
  Closing it needs a migration (`0017`) adding `provider`, a field on
  `db.LLMUsage`, that field in the INSERT, and the value supplied where the
  recorder is built (`llmrec.Recorder` carries `model` and `prof` today,
  `llmrec/llmrec.go:356-357`).

Not done yet on purpose: the direct path does not exist, so there is nothing to
wire. Add the column and the field when the first direct caller lands, so the
insert point carries both from its first row.

## D3 - A key counts only after a real 200 on one of the four target models.

Registration is not coverage. A key that has never returned 200 for GLM 5.4
Flash, GLM 5.3 Flash, DeepSeek V4.1 Flash or DeepSeek V4 Flash is listed as
untested, not as a provider.

Counts as of 17 Dec 2026, measured:

- GLM 5.3 Flash - 1 key. NVIDIA NIM, `z-ai/glm-5.3-flash`, HTTP 200.
- GLM 5.4 Flash - 0 keys. Free route is AIHubMix `coding-glm-5.4-free`
  (5 RPM, 1M TPM); no key held.
- DeepSeek V4.1 Flash - 0 keys. Paid on OpenRouter; DeepSeek direct is 402 with
  a $0.00 balance; free routes are OpenCode and AMD, no keys.
- DeepSeek V4 Flash - 0 keys. Paid on OpenRouter; free only via AMD.
