package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmpool/dbwriter"
)

type capture struct{ rows []llmpool.UsageRow }

func (c *capture) RecordUsage(u llmpool.UsageRow) error { c.rows = append(c.rows, u); return nil }

type out struct {
	Scenario string `json:"scenario"`
	Role     string `json:"role"`
	Provider string `json:"provider"`
	Pinned   string `json:"pinned_model"`
	Served   string `json:"served_model"`
	Fallback bool   `json:"fallback"`
	Status   string `json:"status"`
	Answer   string `json:"answer"`
	Latency  int    `json:"latency_ms"`
	Err      string `json:"error,omitempty"`
}

func main() {
	cfg := os.Getenv("ARTEX_POOL_ROLES")
	if cfg == "" {
		cfg = "config/pool-roles.json"
	}
	roles, err := llmpool.LoadRoles(cfg)
	if err != nil {
		fmt.Println("load roles:", err)
		os.Exit(1)
	}
	roles.Worker = "pool"
	roles.AttemptTimeout = 25 * time.Second
	roles.Logf = func(format string, args ...any) { fmt.Printf("[attempt] "+format+"\n", args...) }

	var database *db.DB
	if dsn := os.Getenv("ARTEX_PROOF_DSN"); dsn != "" {
		database, err = db.Open(dsn)
		if err != nil {
			fmt.Println("open db:", err)
			os.Exit(1)
		}
		if err := database.EnsureLLMUsageTable(); err != nil {
			fmt.Println("ensure table:", err)
			os.Exit(1)
		}
		roles.Usage = dbwriter.Writer{DB: database}
	} else {
		roles.Usage = &capture{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	q := "What is 17*23-8? Reply with only the number."
	type scenario struct {
		name     string
		role     string
		dropEnvs []string
	}
	scenarios := []scenario{
		{name: "deepseek-primary", role: "planner"},
		{name: "glm-primary", role: "response_parsing"},
		{name: "forced-fallback", role: "planner", dropEnvs: []string{"ARTEX_KEY_DAHL_1", "ARTEX_KEY_BAZARLINK_1"}},
	}

	var results []out
	for _, sc := range scenarios {
		saved := map[string]string{}
		for _, k := range sc.dropEnvs {
			saved[k] = os.Getenv(k)
			os.Unsetenv(k)
		}
		res, err := roles.CallRole(ctx, sc.role, q)
		for k, v := range saved {
			os.Setenv(k, v)
		}
		row := out{Scenario: sc.name, Role: sc.role, Provider: res.Provider, Pinned: res.Model,
			Served: res.AnsweredModel, Fallback: res.Fallback, Status: res.Status,
			Answer: trim(res.Content, 60), Latency: res.LatencyMs}
		if err != nil {
			row.Status = "error"
			row.Err = err.Error()
		}
		results = append(results, row)
	}
	b, _ := json.MarshalIndent(results, "", "  ")
	fmt.Println(string(b))

	if database != nil {
		rows, err := database.Query("SELECT COALESCE(provider,''), COALESCE(model,''), COALESCE(role,''), COALESCE(fallback,false), status FROM llm_usage ORDER BY ts DESC LIMIT 6")
		if err != nil {
			fmt.Println("read back:", err)
			return
		}
		defer rows.Close()
		fmt.Println("llm_usage rows (provider | model | role | fallback | status):")
		for rows.Next() {
			var p, m, r, st string
			var f bool
			if err := rows.Scan(&p, &m, &r, &f, &st); err != nil {
				fmt.Println("scan:", err)
				continue
			}
			fmt.Printf("  %s | %s | %s | %v | %s\n", p, m, r, f, st)
		}
	}
}

func trim(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
