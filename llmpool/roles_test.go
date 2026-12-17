package llmpool

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func writeRoles(t *testing.T, cfg Roles) string {
	t.Helper()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "roles.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The role split routes by role, and when the role's own family has no usable key
// the fallback family serves the call and the row says so.
func TestCallRoleRoutesAndRecordsFallback(t *testing.T) {
	ds := stubProvider(t, http.StatusOK, "383", "")
	defer ds.Close()
	glm := stubProvider(t, http.StatusOK, "383", "")
	defer glm.Close()

	cfg := Roles{
		Pools: map[string][]ProviderRef{
			"deepseek": {{Provider: "dahl", BaseURL: ds.URL, Model: "deepseek-ai/DeepSeek-V4-Flash-0731", KeyEnv: "TEST_DS_KEY"}},
			"glm":      {{Provider: "nvidia", BaseURL: glm.URL, Model: "z-ai/glm-5.3-flash", KeyEnv: "TEST_GLM_KEY"}},
		},
		Roles: map[string]RoleSpec{
			"planner":          {Family: "deepseek", Fallback: "glm"},
			"response_parsing": {Family: "glm", Fallback: "deepseek"},
		},
	}
	roles, err := LoadRoles(writeRoles(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	usage := &fakeWriter{}
	roles.Usage = usage
	t.Setenv("TEST_DS_KEY", "k-ds")
	t.Setenv("TEST_GLM_KEY", "k-glm")

	res, err := roles.CallRole(context.Background(), "planner", "q")
	if err != nil {
		t.Fatalf("planner: %v", err)
	}
	if res.Provider != "dahl" || res.Fallback {
		t.Fatalf("planner served by %s fallback=%v, want dahl without fallback", res.Provider, res.Fallback)
	}
	last := usage.rows[len(usage.rows)-1]
	if last.Role != "planner" || last.Fallback || last.Provider != "dahl" {
		t.Errorf("row = %+v, want dahl/planner/no fallback", last)
	}

	os.Unsetenv("TEST_DS_KEY")
	res, err = roles.CallRole(context.Background(), "planner", "q")
	if err != nil {
		t.Fatalf("fallback planner: %v", err)
	}
	if res.Provider != "nvidia" || !res.Fallback {
		t.Fatalf("served by %s fallback=%v, want nvidia as a fallback", res.Provider, res.Fallback)
	}
	last = usage.rows[len(usage.rows)-1]
	if last.Role != "planner" || !last.Fallback || last.Provider != "nvidia" {
		t.Errorf("row = %+v, want nvidia/planner/fallback", last)
	}

	res, err = roles.CallRole(context.Background(), "response_parsing", "q")
	if err != nil || res.Provider != "nvidia" || res.Fallback {
		t.Fatalf("response_parsing = %s fallback=%v err=%v, want nvidia without fallback", res.Provider, res.Fallback, err)
	}
}
