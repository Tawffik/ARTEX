package llmpool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// UsageRow is one provenance row as the pool hands it to whoever owns the
// metering table. It is deliberately a plain struct: the pool writes rows but
// does not know or care where they land, so it needs no database to exist. The
// adapter that turns this into a db.LLMUsage insert lives with the caller that
// has a database (llmpool/dbwriter).
type UsageRow struct {
	TaskID       string
	Worker       string
	Provider     string
	Model        string
	LatencyMs    int
	InputTokens  int
	OutputTokens int
	Status       string // ok | error
	Role         string // the role this call served, when it came through the role split
	Fallback     bool   // true when the fallback family served instead of the role's own
}

// UsageWriter is the metering sink: anything that can record a row.
type UsageWriter interface {
	RecordUsage(UsageRow) error
}

// Direct is one call to a provider's own endpoint with a pinned model id — the
// direct path. It is deliberately not a pool, a chain or a failover: it takes
// exactly one provider, one key and one model, makes the call, and meters it.
//
// Why it exists: the gateway serves a fixed catalog of bare short ids and cannot
// route a model it does not carry, so a pinned id it lacks has no other way to
// answer. Every call here is pinned — there is no "auto" on this path, because
// auto means "whatever is cheapest", which is by definition not a pinned model.
type Direct struct {
	Provider string       // provider name recorded on the provenance row, e.g. "nvidia"
	Model    string       // the pinned model id sent to the provider, recorded as sent
	BaseURL  string       // provider base, e.g. https://integrate.api.nvidia.com/v1
	APIKey   string       // the provider's key; never logged, never recorded
	Usage    UsageWriter  // metering sink; nil skips metering (only for smoke runs)
	Client   *http.Client // optional; defaults to a 120s-timeout client
	TaskID   string       // optional task registry id for the metering row
	Worker   string       // optional lane name for the metering row ("pool", "worker", ...)
}

// DirectResult is what the provider answered, plus the metering row it produced.
type DirectResult struct {
	Provider      string `json:"provider"`
	Model         string `json:"model"`          // the pinned id we sent
	AnsweredModel string `json:"answered_model"` // the id the provider reported back
	Content       string `json:"content"`
	InputTokens   int    `json:"input_tokens"`
	OutputTokens  int    `json:"output_tokens"`
	LatencyMs     int    `json:"latency_ms"`
	Role          string `json:"role,omitempty"`
	Fallback      bool   `json:"fallback,omitempty"`
	Status        string `json:"status"`      // ok | error
	StatusCode    int    `json:"status_code"` // provider HTTP status, 0 when the request never got one
	RetryAfter    string `json:"retry_after"` // the provider's own Retry-After header, when it sent one
}

type directRequest struct {
	Model       string          `json:"model"`
	Messages    []directMessage `json:"messages"`
	MaxTokens   int             `json:"max_tokens,omitempty"`
	Temperature float64         `json:"temperature"`
	Stream      bool            `json:"stream"`
}

type directMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type directResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// Complete sends one prompt to the provider with the pinned model id and writes
// the provenance row through Usage. A provider error is returned as an error and
// still writes a row with status "error", so the ledger stays complete.
func (d *Direct) Complete(ctx context.Context, prompt string) (DirectResult, error) {
	res := DirectResult{Provider: d.Provider, Model: d.Model, Status: "error"}
	started := time.Now()

	body, err := json.Marshal(directRequest{
		Model:     d.Model,
		Messages:  []directMessage{{Role: "user", Content: prompt}},
		MaxTokens: 256,
		Stream:    false,
	})
	if err != nil {
		return res, fmt.Errorf("marshal request: %w", err)
	}

	url := strings.TrimRight(d.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return res, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.APIKey)
	// A normal browser User-Agent: at least one provider (AetherComputee) sits
	// behind Cloudflare and answers 403 code 1010 to the default Go agent.
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")

	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		res.LatencyMs = int(time.Since(started).Milliseconds())
		d.record(&res)
		return res, fmt.Errorf("%s %s: %w", d.Provider, d.Model, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	res.LatencyMs = int(time.Since(started).Milliseconds())
	res.StatusCode = resp.StatusCode
	res.RetryAfter = resp.Header.Get("Retry-After")

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		d.record(&res)
		return res, fmt.Errorf("%s %s: HTTP %d: %s", d.Provider, d.Model, resp.StatusCode, snippet(raw))
	}

	var parsed directResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		d.record(&res)
		return res, fmt.Errorf("%s %s: decode response: %w", d.Provider, d.Model, err)
	}
	if len(parsed.Choices) == 0 {
		d.record(&res)
		return res, fmt.Errorf("%s %s: no choices in response: %s", d.Provider, d.Model, snippet(raw))
	}
	res.Content = parsed.Choices[0].Message.Content
	res.AnsweredModel = parsed.Model
	res.InputTokens = parsed.Usage.PromptTokens
	res.OutputTokens = parsed.Usage.CompletionTokens
	res.Status = "ok"
	res.StatusCode = resp.StatusCode
	d.record(&res)
	return res, nil
}

// record writes the one provenance row for this call: the provider that served
// it and the model id that was pinned, whichever path made the call.
func (d *Direct) record(res *DirectResult) {
	if d.Usage == nil {
		return
	}
	row := UsageRow{
		TaskID:       d.TaskID,
		Worker:       d.Worker,
		Provider:     d.Provider,
		Model:        d.Model,
		LatencyMs:    res.LatencyMs,
		InputTokens:  res.InputTokens,
		OutputTokens: res.OutputTokens,
		Status:       res.Status,
	}
	// A lost metering row must never break the call it meters.
	_ = d.Usage.RecordUsage(row)
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 400 {
		return s[:400] + "..."
	}
	return s
}
