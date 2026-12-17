// Package dbwriter is the one place the pool's metering rows meet the database.
// The pool itself has no dependency on db; a caller that holds a *db.DB wraps it
// in a Writer and the provenance row lands in llm_usage as before.
package dbwriter

import (
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
)

// Writer records pool usage rows into the llm_usage ledger.
type Writer struct {
	DB *db.DB
}

// RecordUsage writes one provenance row: provider, the pinned model, tokens,
// latency and status. It satisfies llmpool.UsageWriter.
func (w Writer) RecordUsage(r llmpool.UsageRow) error {
	if w.DB == nil {
		return nil
	}
	return w.DB.InsertLLMUsage(&db.LLMUsage{
		TaskID:       r.TaskID,
		Worker:       r.Worker,
		Model:        r.Model,
		Provider:     r.Provider,
		LatencyMs:    r.LatencyMs,
		InputTokens:  r.InputTokens,
		OutputTokens: r.OutputTokens,
		Status:       r.Status,
		Role:         r.Role,
		Fallback:     r.Fallback,
	})
}
