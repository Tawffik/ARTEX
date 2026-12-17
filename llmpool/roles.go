package llmpool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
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
	Usage  UsageWriter
	TaskID string
	Worker string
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
	for _, f := range families {
		for _, ref := range r.Pools[f.family] {
			key := os.Getenv(ref.KeyEnv)
			if key == "" {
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
			res, err := d.Complete(ctx, prompt)
			if err == nil {
				res.Role, res.Fallback = role, f.fallback
				return res, nil
			}
			lastErr = err
		}
	}
	if lastErr == nil {
		return DirectResult{Status: "error"}, fmt.Errorf("role %q: no key configured for family %q or %q", role, spec.Family, spec.Fallback)
	}
	return DirectResult{Status: "error"}, fmt.Errorf("role %q: every key in %q and %q failed: %w", role, spec.Family, spec.Fallback, lastErr)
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
