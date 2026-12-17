package llmpool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// ProviderRef is one entry in a pool order: which provider, where, which pinned
// model id, and the name of the environment variable that holds its key. The
// order holds references, never key values, so this file is safe to commit and
// the config can change without a rebuild.
type ProviderRef struct {
	Provider string `json:"provider"`
	BaseURL  string `json:"base_url"`
	Model    string `json:"model"`
	KeyEnv   string `json:"key_env"`

	// SingleCallOnly keeps a provider out of role chains: a 1 rpm provider in a
	// fallback chain is the thing that always times out. It stays available for
	// one-off calls, just never as a hop a role depends on.
	SingleCallOnly bool `json:"single_call_only,omitempty"`

	// TimeoutSeconds overrides the chain's per-attempt timeout for this provider.
	// NVIDIA's NIM endpoint regularly needs more than 25s to first byte from a
	// GitHub runner, which is why the GLM primary kept being skipped.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

// RoleSpec says which model family a role belongs to and which family takes over
// when that one fails or is rate limited.
type RoleSpec struct {
	Family   string `json:"family"`
	Fallback string `json:"fallback"`
	Why      string `json:"why,omitempty"`
}

// Roles is the whole routing table: ordered pools per family, and the role split.
type Roles struct {
	Pools  map[string][]ProviderRef `json:"pools"`
	Roles  map[string]RoleSpec      `json:"roles"`
	Usage  UsageWriter              `json:"-"`
	TaskID string
	Worker string

	// AttemptTimeout bounds one attempt so a slow provider cannot eat the whole
	// budget for the chain. Default 25s.
	AttemptTimeout time.Duration `json:"-"`
	// Logf receives one line per attempt: provider, model, status, error excerpt.
	Logf func(format string, args ...any) `json:"-"`
}

// LoadRoles reads the routing table. ARTEX_POOL_ROLES overrides the path so the
// split can be changed in production without a rebuild.
func LoadRoles(path string) (*Roles, error) {
	if path == "" {
		path = os.Getenv("ARTEX_POOL_ROLES")
	}
	if path == "" {
		path = "config/pool-roles.json"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read pool roles %s: %w", path, err)
	}
	var r Roles
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("parse pool roles %s: %w", path, err)
	}
	return &r, nil
}

// CallRole serves one call for a role: the role's own family first, in pool
// order, then the fallback family. Every attempt is metered with the role and
// whether it was served by the fallback family, so "how often did we fall back"
// is a query rather than a guess.
func (r *Roles) CallRole(ctx context.Context, role, prompt string) (DirectResult, error) {
	spec, ok := r.Roles[role]
	if !ok {
		return DirectResult{Status: "error"}, fmt.Errorf("unknown role %q", role)
	}
	families := []struct {
		family   string
		fallback bool
	}{{spec.Family, false}}
	if spec.Fallback != "" && spec.Fallback != spec.Family {
		families = append(families, struct {
			family   string
			fallback bool
		}{spec.Fallback, true})
	}

	var lastErr error
	timeout := r.AttemptTimeout
	if timeout == 0 {
		timeout = 25 * time.Second
	}
	for _, f := range families {
		for _, ref := range r.Pools[f.family] {
			if ref.SingleCallOnly {
				r.logf("skip %s (%s): single-call-only provider, not part of a role chain", ref.Provider, ref.Model)
				continue
			}
			key := os.Getenv(ref.KeyEnv)
			if key == "" {
				r.logf("skip %s (%s): %s is not set", ref.Provider, ref.Model, ref.KeyEnv)
				continue
			}
			d := &Direct{
				Provider: ref.Provider,
				Model:    ref.Model,
				BaseURL:  ref.BaseURL,
				APIKey:   key,
				Usage:    roleWriter{r.Usage, role, f.fallback},
				TaskID:   r.TaskID,
				Worker:   r.Worker,
			}
			attemptTimeout := timeout
			if ref.TimeoutSeconds > 0 {
				attemptTimeout = time.Duration(ref.TimeoutSeconds) * time.Second
			}
			actx, cancel := context.WithTimeout(ctx, attemptTimeout)
			res, err := d.Complete(actx, prompt)
			cancel()
			if err == nil {
				res.Role, res.Fallback = role, f.fallback
				r.logf("served role %q by %s (%s) in %dms%s", role, ref.Provider, ref.Model, res.LatencyMs, fallbackNote(f.fallback))
				return res, nil
			}
			r.logf("failed %s (%s) for role %q: http=%d %s%s", ref.Provider, ref.Model, role, res.StatusCode, excerpt(err.Error()), fallbackNote(f.fallback))
			lastErr = err
		}
	}
	if lastErr == nil {
		return DirectResult{Status: "error"}, fmt.Errorf("role %q: no key configured for family %q or %q", role, spec.Family, spec.Fallback)
	}
	return DirectResult{Status: "error"}, fmt.Errorf("role %q: every key in %q and %q failed: %w", role, spec.Family, spec.Fallback, lastErr)
}

func (r *Roles) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

func fallbackNote(f bool) string {
	if f {
		return " [fallback family]"
	}
	return ""
}

func excerpt(s string) string {
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return s
}

// roleWriter stamps the role and fallback flag onto each metering row.
type roleWriter struct {
	inner    UsageWriter
	role     string
	fallback bool
}

func (w roleWriter) RecordUsage(u UsageRow) error {
	if w.inner == nil {
		return nil
	}
	u.Role = w.role
	u.Fallback = w.fallback
	return w.inner.RecordUsage(u)
}

// Order returns the pool order for a family as provider names, for reporting.
func (r *Roles) Order(family string) []string {
	var out []string
	for _, ref := range r.Pools[family] {
		out = append(out, fmt.Sprintf("%s:%s", ref.Provider, ref.Model))
	}
	return out
}

// RoleMap is the role split as role -> family (fallback), for reporting.
func (r *Roles) RoleMap() map[string]string {
	out := map[string]string{}
	for name, spec := range r.Roles {
		out[name] = strings.TrimSpace(spec.Family + " -> " + spec.Fallback)
	}
	return out
}
