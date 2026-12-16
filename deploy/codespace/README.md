# ARTEX in a GitHub Codespace

2-core / 8 GB / 32 GB, GitHub Free. 120 core-hours a month is 60 hours of a
2-core codespace; storage accrues hourly whether the codespace runs or not, so
the codespace should be stopped when idle and deleted when the work is done.

## What a fresh codespace has

| Piece | Where it comes from | Size |
|---|---|---|
| ARTEX binary | `dist/artex-linux-amd64`, built by `scripts/build-release.sh` **outside** the codespace | 57 MB |
| Skills (40: 11 built-in + 26 `zt-*` + 3 method) | the repo, `skills/`, loaded via `ARTEX_SKILL_DIR` | 0.6 MB |
| Skill visibility + MCP registrations | `server/seed_zt.go`, flag `zt_skills_visibility_v1`, rebuilt from the repo on any fresh database | 0 |
| Postgres | `deploy/codespace/pg-up.sh`, a user-owned cluster on `/tmp:5433`, no root daemon | 70 MB |
| Gateway (FreeLLMAPI) | `deploy/codespace/gateway/setup.sh` + `chain.sql` | ~200 MB |
| Browser | `@playwright/mcp` in the image, plus Chrome | 460 MB |
| ffuf, sqlmap, bbot | the image / pip | ~60 MB |

Runtime footprint: about 1.1 GB. With the Go toolchain it would be 4.5 GB, which
is why the toolchain is deliberately not in the image.

## What is still missing after a fresh start

`deploy/codespace/report-gaps.sh` prints this on every start; it is the list, not
a memory of the list.

1. **Scanners**: httpx, nuclei, katana, subfinder, dalfox. `post-create.sh`
   fetches the released linux_amd64 binaries rather than building them, because
   the current ProjectDiscovery releases need Go >= 1.27.4 and installing that
   toolchain costs more storage than the whole deployment.
2. **Isolation**: ARTEX drops privileges only when it starts as root. In a
   codespace that is `sudo -E artex -exec-uid 10001 -exec-gid 10001`. Started as
   `vscode`, it prints AGENT ISOLATION IS DEGRADED and its agents can read the
   server keys.
3. **Proof rigs**: `zt_rigs.py` is not callable from a worker. The planned shape
   is a stdio MCP server that imports it and exposes one tool per `prove_*`
   function, returning PROVEN / NOT-PROVEN / NOT-MEASURED / BLOCKED.
4. **Docker privilege drop**: untested in a codespace. Item 2 is the path that
   does not need it.
5. **The gateway key**: created once in the gateway UI, saved to
   `~/.artex-gateway-key`. Not a secret the repo can carry.
6. **Race-condition row**: the attack table has no row for it; the practice entry
   does not exist yet either.

## Order of operations

```
bash deploy/codespace/post-create.sh          # once
bash deploy/codespace/gateway/setup.sh        # once, then keep it running
sudo -E artex -exec-uid 10001 -exec-gid 10001 # the engine
```

`ARTEX_SKILL_DIR` must point at the repo's `skills/`, never at a temporary path:
that is the difference between a restart and a reset.
