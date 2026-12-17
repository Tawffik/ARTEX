package llmpool

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// KeyState is what the pool knows about one credential right now.
type KeyState string

const (
	KeyLive    KeyState = "live"    // last call answered, or never tried
	KeyCooling KeyState = "cooling" // rate limited or a transient failure; back at ResetAt
	KeyDead    KeyState = "dead"    // 401/402: the credential is not going to work again by itself
)

// Key is one credential on one provider for one pinned model id. A key belongs
// to exactly one model's order: a key that is best for GLM is not automatically
// in the DeepSeek order, because the model id it can serve is the thing that
// matters.
type Key struct {
	Provider  string // recorded on the provenance row
	Model     string // the pinned id this key serves on this provider
	BaseURL   string
	APIKey    string
	Headroom  int64   // tokens left today, from the provider's own quota
	LatencyMs int     // last observed latency, for ordering
	QuotaDay  int64   // the provider's published daily ceiling, 0 when unknown
	Strength  int     // how well this provider serves this model, 0-5: model quality first
	FailRate  float64 // observed failures per attempt, 0-1: throttling and errors second

	// Before runs before the first call to this key, once per call attempt. It
	// exists for providers whose quota is not live until something is done
	// first - AetherComputee's 5M tokens/day return 429 insufficient_quota
	// until the daily claim is made on the dashboard, and it resets at midnight
	// IST. Without this the pool would silently demote the largest quota it has.
	// An error from Before skips the key and cools it briefly; nothing is metered
	// because no completion was attempted.
	Before func(ctx context.Context) error

	State   KeyState
	ResetAt time.Time // when a cooling key becomes eligible again
	LastErr string
}

func (k *Key) eligible(now time.Time) bool {
	switch k.State {
	case KeyDead:
		return false
	case KeyCooling:
		return !now.Before(k.ResetAt)
	default:
		return true
	}
}

// Ordered is one ordered list per model id. Within a model the order is by what
// decides the next call: headroom left today, then latency, then quota size.
// Call walks the list in order, so when the first key stops the next one serves
// the same call with nothing else changing.
type Ordered struct {
	byModel map[string][]*Key
	Usage   UsageWriter
	TaskID  string
	Worker  string
	Now     func() time.Time
}

func NewOrdered(usage UsageWriter) *Ordered {
	return &Ordered{byModel: map[string][]*Key{}, Usage: usage, Now: time.Now}
}

// Add inserts a key into its model's order and re-sorts that order.
func (o *Ordered) Add(k *Key) {
	if k.State == "" {
		k.State = KeyLive
	}
	o.byModel[k.Model] = append(o.byModel[k.Model], k)
	o.sort(k.Model)
}

// sort keeps the order deterministic: more headroom first, then lower latency,
// then larger daily quota. Keys with no headroom figure sort last within live.
func (o *Ordered) sort(model string) {
	list := o.byModel[model]
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && less(list[j], list[j-1]); j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}

// less ranks by what decides the next call, in the order that matters: how well
// the provider serves this model, then how often it fails or throttles, then the
// quota it can actually draw, then speed. Quota alone is not the ranking.
func less(a, b *Key) bool {
	if a.Strength != b.Strength {
		return a.Strength > b.Strength
	}
	if a.FailRate != b.FailRate {
		return a.FailRate < b.FailRate
	}
	if a.Headroom != b.Headroom {
		return a.Headroom > b.Headroom
	}
	if a.LatencyMs != b.LatencyMs {
		return a.LatencyMs < b.LatencyMs
	}
	return a.QuotaDay > b.QuotaDay
}

// Order returns the current order for a model, as the pool would walk it.
func (o *Ordered) Order(model string) []*Key { return append([]*Key(nil), o.byModel[model]...) }

// Call makes one completion on the pinned model id, trying each eligible key in
// order until one answers. Every attempt meters its own row through the direct
// path, so "the next one took over" is visible in the ledger: the row for the
// key that answered carries that key's provider and the pinned model.
func (o *Ordered) Call(ctx context.Context, model, prompt string) (DirectResult, error) {
	now := o.Now()
	var lastErr error
	var tried []string
	for _, k := range o.byModel[model] {
		if !k.eligible(now) {
			continue
		}
		if k.Before != nil {
			if err := k.Before(ctx); err != nil {
				k.State = KeyCooling
				k.ResetAt = now.Add(60 * time.Second)
				k.LastErr = "pre-call hook: " + err.Error()
				lastErr = err
				continue
			}
		}
		d := &Direct{
			Provider: k.Provider,
			Model:    k.Model,
			BaseURL:  k.BaseURL,
			APIKey:   k.APIKey,
			Usage:    o.Usage,
			TaskID:   o.TaskID,
			Worker:   o.Worker,
		}
		res, err := d.Complete(ctx, prompt)
		k.LatencyMs = res.LatencyMs
		if err == nil {
			k.State = KeyLive
			k.LastErr = ""
			return res, nil
		}
		tried = append(tried, k.Provider)
		k.LastErr = err.Error()
		o.park(k, res, now)
		lastErr = err
	}
	if lastErr == nil {
		return DirectResult{Model: model, Status: "error"}, fmt.Errorf("%s: no key in the order is eligible right now", model)
	}
	return DirectResult{Model: model, Status: "error"}, fmt.Errorf("%s: every eligible key failed (%s): %w", model, strings.Join(tried, ", "), lastErr)
}

// park sets the state the provider's answer calls for: 429 cools until its own
// retry-after, 401/402 is dead, anything else transient cools briefly.
func (o *Ordered) park(k *Key, res DirectResult, now time.Time) {
	switch res.StatusCode {
	case 401, 402, 403:
		k.State = KeyDead
	case 429:
		k.State = KeyCooling
		k.ResetAt = now.Add(retryAfter(res.RetryAfter, 60*time.Second))
	default:
		if res.StatusCode >= 500 || res.StatusCode == 0 {
			k.State = KeyCooling
			k.ResetAt = now.Add(60 * time.Second)
		}
	}
}

// retryAfter reads the provider's own Retry-After, in seconds or as a number of
// seconds; anything it cannot read falls back to the caller's default.
func retryAfter(v string, def time.Duration) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return def
	}
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second
	}
	return def
}

// Table is the plain per-key state the pool can be reasoned about from.
func (o *Ordered) Table() []map[string]string {
	var out []map[string]string
	for model, list := range o.byModel {
		for i, k := range list {
			out = append(out, map[string]string{
				"model":    model,
				"position": strconv.Itoa(i + 1),
				"provider": k.Provider,
				"state":    string(k.State),
				"reset_at": k.ResetAt.Format(time.RFC3339),
				"last_err": k.LastErr,
			})
		}
	}
	return out
}
