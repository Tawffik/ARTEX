package llmpool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func stubProvider(t *testing.T, status int, answer string, retryAfter string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			json.NewEncoder(w).Encode(map[string]any{
				"model":   "z-ai/glm-5.3-flash",
				"choices": []any{map[string]any{"message": map[string]any{"content": answer}}},
				"usage":   map[string]any{"prompt_tokens": 5, "completion_tokens": 3},
			})
			return
		}
		w.Write([]byte(`{"error":"throttled"}`))
	}))
}

// The forced-failure proof: the first key in the GLM order is exhausted, and the
// same call is served by the second key with the same pinned model id. The row
// says which provider answered, so the takeover is visible in the ledger.
func TestOrderedFailsOverToNextKey(t *testing.T) {
	first := stubProvider(t, http.StatusTooManyRequests, "", "30")
	defer first.Close()
	second := stubProvider(t, http.StatusOK, "served by the second key", "")
	defer second.Close()

	usage := &fakeWriter{}
	now := time.Date(2026, 12, 17, 5, 0, 0, 0, time.UTC)
	o := NewOrdered(usage)
	o.Worker = "pool"
	o.Now = func() time.Time { return now }

	o.Add(&Key{Provider: "aihubmix", Model: "z-ai/glm-5.3-flash", BaseURL: first.URL, APIKey: "k1", Headroom: 1_000_000, QuotaDay: 1_000_000})
	o.Add(&Key{Provider: "beatapi", Model: "z-ai/glm-5.3-flash", BaseURL: second.URL, APIKey: "k2", Headroom: 900_000, QuotaDay: 100_000})

	order := o.Order("z-ai/glm-5.3-flash")
	if len(order) != 2 || order[0].Provider != "aihubmix" {
		t.Fatalf("order = %v, want aihubmix first on headroom", order)
	}

	res, err := o.Call(context.Background(), "z-ai/glm-5.3-flash", "say pong")
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if res.Provider != "beatapi" || res.Content != "served by the second key" {
		t.Fatalf("served by %+v, want beatapi", res)
	}

	// Two rows: the attempt that was throttled and the one that answered.
	if len(usage.rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(usage.rows))
	}
	if usage.rows[0].Provider != "aihubmix" || usage.rows[0].Status != "error" {
		t.Errorf("first row = %+v, want aihubmix error", usage.rows[0])
	}
	last := usage.rows[1]
	if last.Provider != "beatapi" || last.Model != "z-ai/glm-5.3-flash" || last.Status != "ok" {
		t.Errorf("serving row = %+v, want beatapi / z-ai/glm-5.3-flash / ok", last)
	}

	// The throttled key is cooling for the provider's own retry-after.
	if order[0].State != KeyCooling || !order[0].ResetAt.Equal(now.Add(30*time.Second)) {
		t.Errorf("first key = %s reset %v, want cooling until +30s", order[0].State, order[0].ResetAt)
	}

	// The next call skips the cooling key without anything else changing.
	usage.rows = nil
	if _, err := o.Call(context.Background(), "z-ai/glm-5.3-flash", "say pong"); err != nil {
		t.Fatalf("second Call: %v", err)
	}
	if len(usage.rows) != 1 || usage.rows[0].Provider != "beatapi" {
		t.Fatalf("rows after second call = %+v, want one beatapi row", usage.rows)
	}
}

func TestOrderedMarksDeadKeyAndSkipsIt(t *testing.T) {
	unauthorised := stubProvider(t, http.StatusUnauthorized, "", "")
	defer unauthorised.Close()
	ok := stubProvider(t, http.StatusOK, "alive", "")
	defer ok.Close()

	o := NewOrdered(&fakeWriter{})
	o.Now = func() time.Time { return time.Date(2026, 12, 17, 5, 0, 0, 0, time.UTC) }
	o.Add(&Key{Provider: "pollinations", Model: "deepseek-v4.1-flash", BaseURL: unauthorised.URL, APIKey: "bad", Headroom: 2_000_000})
	o.Add(&Key{Provider: "bazaarlink", Model: "deepseek-v4.1-flash", BaseURL: ok.URL, APIKey: "good", Headroom: 1_000_000})

	res, err := o.Call(context.Background(), "deepseek-v4.1-flash", "hi")
	if err != nil || res.Provider != "bazaarlink" {
		t.Fatalf("Call = %+v, %v; want bazaarlink to serve", res, err)
	}
	order := o.Order("deepseek-v4.1-flash")
	if order[0].State != KeyDead {
		t.Errorf("first key state = %s, want dead on 401", order[0].State)
	}
	// A dead key is never retried, even long after the cooling window.
	o.Now = func() time.Time { return time.Date(2026, 12, 18, 5, 0, 0, 0, time.UTC) }
	if order[0].eligible(o.Now()) {
		t.Error("dead key became eligible again")
	}
}
