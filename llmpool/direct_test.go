package llmpool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeWriter struct{ rows []UsageRow }

func (f *fakeWriter) RecordUsage(u UsageRow) error {
	f.rows = append(f.rows, u)
	return nil
}

func openAIServer(t *testing.T, status int, answer string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("path = %q, want /chat/completions", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("auth = %q, want the provider key", got)
		}
		var req directRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if req.Model != "z-ai/glm-5.3-flash" {
			t.Errorf("model sent = %q, want the pinned id", req.Model)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			json.NewEncoder(w).Encode(map[string]any{
				"model":   "z-ai/glm-5.3-flash",
				"choices": []any{map[string]any{"message": map[string]any{"content": answer}}},
				"usage":   map[string]any{"prompt_tokens": 11, "completion_tokens": 7},
			})
			return
		}
		w.Write([]byte(`{"error":"rate limited"}`))
	}))
}

// The provenance row is the point of the direct path: provider and the pinned
// model id, written whichever way the call went.
func TestDirectWritesProvenanceRow(t *testing.T) {
	srv := openAIServer(t, http.StatusOK, "pong")
	defer srv.Close()

	usage := &fakeWriter{}
	d := &Direct{
		Provider: "nvidia",
		Model:    "z-ai/glm-5.3-flash",
		BaseURL:  srv.URL,
		APIKey:   "test-key",
		Usage:    usage,
		Worker:   "pool",
	}
	res, err := d.Complete(context.Background(), "say pong")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if res.Content != "pong" || res.Status != "ok" {
		t.Fatalf("result = %+v, want content pong and status ok", res)
	}
	if len(usage.rows) != 1 {
		t.Fatalf("rows written = %d, want exactly 1", len(usage.rows))
	}
	row := usage.rows[0]
	if row.Provider != "nvidia" || row.Model != "z-ai/glm-5.3-flash" {
		t.Errorf("row provider/model = %q/%q, want nvidia / z-ai/glm-5.3-flash", row.Provider, row.Model)
	}
	if row.Status != "ok" || row.InputTokens != 11 || row.OutputTokens != 7 {
		t.Errorf("row = %+v, want ok with 11/7 tokens", row)
	}
}

func TestDirectErrorStillRecordsRow(t *testing.T) {
	srv := openAIServer(t, http.StatusTooManyRequests, "")
	defer srv.Close()

	usage := &fakeWriter{}
	d := &Direct{Provider: "nvidia", Model: "z-ai/glm-5.3-flash", BaseURL: srv.URL, APIKey: "test-key", Usage: usage}
	if _, err := d.Complete(context.Background(), "say pong"); err == nil {
		t.Fatal("Complete: want an error on HTTP 429")
	}
	if len(usage.rows) != 1 || usage.rows[0].Status != "error" {
		t.Fatalf("rows = %+v, want one row with status error", usage.rows)
	}
	if usage.rows[0].Provider != "nvidia" {
		t.Errorf("row provider = %q, want nvidia even on error", usage.rows[0].Provider)
	}
}
