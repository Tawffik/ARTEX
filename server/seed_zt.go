package server

// Seed the ZT knowledge deployment: the converted attack-table skills become
// visible to the agents that act on them, and the two MCP servers this
// deployment relies on are registered - both from the repository, not from a
// hand-inserted database state.
//
// One-time per database, guarded by the setting key below. A fresh database
// (new codespace, dropped volume, restored backup) rebuilds all of it at boot,
// which is what makes the deployment survive a restart instead of living in
// whatever someone typed into psql once.

import (
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const ztSeedFlag = "zt_skills_visibility_v1"

// ztSeedAgents are the agent keys that receive every ZT skill: the planner
// chooses the class, the worker executes it, the pentest agent runs solo.
var ztSeedAgents = []string{"planner", "worker", "pentest"}

// ztSeedExtraSkills are the hand-written method skills that are not generated
// from the attack table but belong to the same deployment.
var ztSeedExtraSkills = []string{"authz-diff", "cors-token-trust", "frameable-surface", "hunter-reasoning", "hunt-order"}

// ztSeedMCPServers mirrors the two servers this deployment needs. Paths are
// resolved against the skill/deploy root at seed time so the same seed works in
// a codespace, a container and a bare checkout.
type ztMCPSeed struct {
	name    string
	command string
	args    []string
	env     string
}

func (s *Server) seedZTKnowledge() {
	if s.m.pg == nil {
		return
	}
	if v, _, _ := s.m.pg.GetSetting(ztSeedFlag); v == "done" {
		return
	}

	// 1. Skills present on disk become visible to the agents that use them.
	names := append([]string{}, ztSeedExtraSkills...)
	if entries, err := os.ReadDir(s.skillDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() || !strings.HasPrefix(e.Name(), "zt-") {
				continue
			}
			if _, err := os.Stat(filepath.Join(s.skillDir, e.Name(), "SKILL.md")); err != nil {
				continue
			}
			names = append(names, e.Name())
		}
	} else {
		log.Printf("[zt-seed] skills dir %s: %v", s.skillDir, err)
	}
	sort.Strings(names)

	agents := 0
	for _, key := range ztSeedAgents {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			log.Printf("[zt-seed] agent %q not found, skipped: %v", key, err)
			continue
		}
		agents++
		for _, name := range names {
			if _, err := s.m.pg.Exec(`INSERT INTO agent_skill_visibility (agent_id, skill_name, enabled)
VALUES ($1,$2,true) ON CONFLICT (agent_id, skill_name) DO NOTHING`, a.ID, name); err != nil {
				log.Printf("[zt-seed] visibility %s/%s: %v", key, name, err)
			}
		}
	}

	// 2. The MCP servers this deployment cannot work without.
	deployRoot := filepath.Dir(s.skillDir) // <root>/skills -> <root>
	proofScript := filepath.Join(deployRoot, "deploy", "mcp", "proof-mcp", "server.py")
	rigScript := filepath.Join(deployRoot, "deploy", "mcp", "rig-mcp", "server.py")
	seeds := []ztMCPSeed{
		{name: "proof-mcp", command: "python3", args: []string{proofScript}, env: "{}"},
		// The proof rigs: zt_rigs.py behind an MCP tool surface, so a worker can run a
		// rig and get its verdict (PROVEN / NOT-PROVEN / NOT-MEASURED) back as data.
		{name: "rigs", command: "python3", args: []string{rigScript},
			env: `{"ZT_RIGS_PATH":"` + filepath.Join(deployRoot, "deploy", "mcp", "rig-mcp", "zt_rigs.py") + `"}`},
		{name: "browser", command: "playwright-mcp", args: []string{"--headless", "--browser", "chromium", "--no-sandbox"}, env: "{}"},
	}
	for _, seed := range seeds {
		args := "[]"
		if len(seed.args) > 0 {
			quoted := make([]string, 0, len(seed.args))
			for _, a := range seed.args {
				quoted = append(quoted, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
			}
			args = "[" + strings.Join(quoted, ",") + "]"
		}
		if _, err := s.m.pg.Exec(`INSERT INTO mcp_servers (name, transport, command, args, env, enabled, timeout_seconds)
SELECT $1,'stdio',$2,$3::jsonb,$4::jsonb,true,120
WHERE NOT EXISTS (SELECT 1 FROM mcp_servers WHERE name=$1)`, seed.name, seed.command, args, seed.env); err != nil {
			log.Printf("[zt-seed] mcp %s: %v", seed.name, err)
		}
	}

	// 3. Make each seeded MCP server visible to the agents that must call it.
	//    A registered server no agent can see is present, not owned.
	for _, seed := range seeds {
		var serverID int64
		if err := s.m.pg.QueryRow(`SELECT id FROM mcp_servers WHERE name=$1`, seed.name).Scan(&serverID); err != nil {
			log.Printf("[zt-seed] mcp %s id: %v", seed.name, err)
			continue
		}
		for _, key := range ztSeedAgents {
			a, err := s.m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				continue
			}
			if _, err := s.m.pg.Exec(`INSERT INTO agent_visibility (agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
VALUES ($1,'mcp',$2,'',true) ON CONFLICT DO NOTHING`, a.ID, serverID); err != nil {
				log.Printf("[zt-seed] visibility %s/%s: %v", key, seed.name, err)
			}
		}
	}

	if err := s.m.pg.SetSetting(ztSeedFlag, "done"); err != nil {
		log.Printf("[zt-seed] flag: %v", err)
		return
	}
	log.Printf("[zt-seed] seeded %d skills for %d agents and %d MCP servers", len(names), agents, len(seeds))
}
