package server

// Pre-dispatch LLM health check.
//
// A dead gateway used to surface as a silent agent: the planner was woken, the
// model call failed, no tool ran, and the only trace was an llm_usage row with
// zero tokens. That reads as a broken agent, not a broken gateway. This checks
// the configured provider before a round dispatches, and records the failure
// with its reason so the two are never confused again.

import (
	"context"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	llmHealthTTL     = 30 * time.Second
	llmHealthTimeout = 8 * time.Second
)

var llmHealth struct {
	mu       sync.Mutex
	checked  time.Time
	ok       bool
	reason   string
	baseURL  string
}

// checkLLMHealth reports whether the configured LLM endpoint answers. The result
// is cached for llmHealthTTL so a heartbeat storm cannot turn this into a probe
// loop of its own. It never blocks a round for longer than llmHealthTimeout.
func (e *Engine) checkLLMHealth(ctx context.Context) (bool, string) {
	base, key := e.llmEndpoint()
	if base == "" {
		return false, "no LLM endpoint configured"
	}

	llmHealth.mu.Lock()
	defer llmHealth.mu.Unlock()
	if llmHealth.baseURL == base && time.Since(llmHealth.checked) < llmHealthTTL {
		return llmHealth.ok, llmHealth.reason
	}

	cctx, cancel := context.WithTimeout(ctx, llmHealthTimeout)
	defer cancel()
	url := strings.TrimRight(base, "/") + "/models"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return e.recordLLMHealth(base, false, err.Error())
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return e.recordLLMHealth(base, false, err.Error())
	}
	defer resp.Body.Close()
	// 401/403 mean the endpoint is alive and the credential is not: a different
	// failure, and worth saying differently.
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return e.recordLLMHealth(base, false, "endpoint reachable but rejected the credential: HTTP "+resp.Status)
	case resp.StatusCode >= 500:
		return e.recordLLMHealth(base, false, "endpoint failing: HTTP "+resp.Status)
	}
	return e.recordLLMHealth(base, true, "")
}

// llmEndpoint is the active profile's base URL and key: the same pair the
// engine builds its provider from at boot.
func (e *Engine) llmEndpoint() (baseURL, apiKey string) {
	if e.m == nil || e.m.pg == nil {
		return "", ""
	}
	p, err := e.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return "", ""
	}
	return p.BaseURL, p.APIKey
}

func (e *Engine) recordLLMHealth(base string, ok bool, reason string) (bool, string) {
	changed := llmHealth.baseURL != base || llmHealth.ok != ok || llmHealth.reason != reason
	llmHealth.checked, llmHealth.ok, llmHealth.reason, llmHealth.baseURL = time.Now(), ok, reason, base
	if changed {
		if ok {
			log.Printf("[health] LLM endpoint %s is answering", base)
		} else {
			log.Printf("[health] LLM endpoint %s is NOT usable: %s - rounds will not dispatch until it answers", base, reason)
		}
	}
	return ok, reason
}
