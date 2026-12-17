package dbwriter

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
)

// The provenance row this adapter writes must land in llm_usage with its
// provider column, which is what migration 0017 added. Skipped unless a DSN is
// supplied, because it needs a real PostgreSQL.
func TestRecordUsageLandsInPostgres(t *testing.T) {
	dsn := os.Getenv("ARTEX_PROOF_DSN")
	if dsn == "" {
		t.Skip("set ARTEX_PROOF_DSN to run the Postgres proof")
	}
	database, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := database.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure llm_usage: %v", err)
	}

	w := Writer{DB: database}
	if err := w.RecordUsage(llmpool.UsageRow{
		Worker:       "pool",
		Provider:     "nvidia",
		Model:        "z-ai/glm-5.3-flash",
		LatencyMs:    412,
		InputTokens:  11,
		OutputTokens: 7,
		Status:       "ok",
	}); err != nil {
		t.Fatalf("record usage: %v", err)
	}

	var provider, model, status string
	var inTok, outTok int
	if err := database.QueryRow(`
SELECT COALESCE(provider,''), COALESCE(model,''), status, input_tokens, output_tokens
FROM llm_usage ORDER BY ts DESC LIMIT 1`).Scan(&provider, &model, &status, &inTok, &outTok); err != nil {
		t.Fatalf("read back row: %v", err)
	}
	t.Logf("llm_usage row: provider=%s model=%s status=%s tokens=%d/%d", provider, model, status, inTok, outTok)
	if provider != "nvidia" || model != "z-ai/glm-5.3-flash" || status != "ok" {
		t.Fatalf("row = %s/%s/%s, want nvidia / z-ai/glm-5.3-flash / ok", provider, model, status)
	}
}

func TestNilDatabaseIsNoOp(t *testing.T) {
	if err := (Writer{}).RecordUsage(llmpool.UsageRow{Provider: "nvidia", Model: "z-ai/glm-5.3-flash", Status: "ok"}); err != nil {
		t.Fatalf("RecordUsage with no db: %v", err)
	}
}
