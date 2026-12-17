# Accumulated work list

Every instruction recorded in this thread, in the order it was given. An item
closes only when something proves it. An item that cannot be done carries its
reason and does not block the rest.

| # | Item | State | Evidence |
|---|------|-------|----------|
| 1 | Attack table (61 rows) converted to ARTEX skills | CLOSED | 26 `zt-*` skills in `skills/`, `skill_usage` rows 1-6 on the rig instance |
| 2 | Skills owned by the repo, not /tmp | CLOSED | `skills/` in the repo, commit 644a0b3; `ARTEX_SKILL_DIR` points at the repo |
| 3 | Visibility + MCP seeding from a versioned key | CLOSED | `server/seed_zt.go`, flag `zt_skills_visibility_v1`; fresh UTF8 DB logged `seeded 30 skills for 3 agents and 3 MCP servers` |
| 4 | Proof rigs callable from a worker | CLOSED | `deploy/mcp/rig-mcp/server.py`, 12 tools; `tool_usage` id 11 `mcp__rigs__rig_redirect_chain` verdict PROVEN |
| 5 | Ledger records MCP calls with verdict and artefact | CLOSED | migration 0016, `meteredMCPTool`; row id 11 |
| 6 | Checkpoint loop cannot stall the engine | CLOSED | fail-soft writer + capture; root cause found: the cluster was SQL_ASCII (22P05 "could not be translated to the server's encoding SQL_ASCII"); UTF8 cluster shows 0 occurrences |
| 7 | Pre-dispatch LLM health check | CLOSED | `server/llm_health.go`; log `[health] LLM endpoint http://127.0.0.1:3001/v1 is answering` |
| 8 | Gateway back, with a real start | CLOSED | `setsid npm run dev`, 401 on /v1/models within 2s |
| 9 | Key seeding script | CLOSED in the sandbox, BLOCKED in the repo | `deploy/codespace/gateway/seed-keys.mjs`, commit 30eb59b; cannot be pushed - no git credentials on this box |
| 10 | hunter-reasoning skill landed and seeded | CLOSED for landing, NOT PROVEN for loading | `skills/hunter-reasoning/SKILL.md`, commit 5882624; seeded to 3 agents; no `skill_usage` row yet |
| 11 | hunt-order skill landed and seeded | CLOSED for landing | `skills/hunt-order/SKILL.md` |
| 12 | SK-078 conditional-control line | CLOSED here, BLOCKED in the corpus | rule stated in hunter-reasoning; SK-078 itself lives in bounty-targets, not on this box |
| 13 | Second copy at `_knowledge/method/HUNTER-REASONING.md` | BLOCKED | no `_knowledge` tree in the ARTEX repo; that path is the corpus repo |
| 14 | Codespace deployment files | CLOSED | `.devcontainer/`, `deploy/codespace/`, `dist/` binary; commit 8336d87 + 23d2c76 |
| 15 | Actions secrets ARTEX_ENCRYPTION_KEY / ARTEX_GATEWAY_PASSWORD | BLOCKED | needs GitHub credentials; none on this box |
| 16 | Self-provisioning pass (tools, MCP, browser wired) | OPEN | tools partially installed (ffuf, sqlmap, bbot; PD scanners blocked on Go 1.27.4); MCP wired and seeded |
| 17 | Bench / scored rounds | DEMOTED by instruction | rounds become the cases; no separate bench build |
| 18 | Proxy found and proven carrying traffic | CLOSED for ARTEX's own proxy | recording proxy on 127.0.0.1:8788, 4 exchanges in `/tmp/data-traffic` index; an external proxy has not been found |
| 19 | The hunt | OPEN | starts after the list; one target at a time, CLOSE row required |
