#!/usr/bin/env bash
# What a fresh start does NOT have. Printed on every post-create and post-start
# so the gap list cannot drift away from the deployment.
set -uo pipefail
miss=()
for t in httpx nuclei katana subfinder dalfox ffuf sqlmap bbot; do
  command -v "$t" >/dev/null 2>&1 || miss+=("$t")
done
printf '[artex-gaps] scanners missing: %s\n' "${miss[*]:-none}"
[ -f "$HOME/freellmapi/server/data/freeapi.db" ] || printf '[artex-gaps] gateway database absent - ARTEX has no model until deploy/codespace/gateway/setup.sh runs\n'
[ -f "$HOME/.artex-gateway-key" ] || printf '[artex-gaps] gateway unified key absent - no authenticated completions\n'
if [ "$(id -u)" = "0" ]; then
  printf '[artex-gaps] isolation: run as root with -exec-uid 10001 to enable the privilege drop\n'
else
  printf '[artex-gaps] isolation: DEGRADED (not root) - agent shells can read the server keys. Start with sudo -E artex -exec-uid 10001\n'
fi
[ -d "$HOME/.artex-pg" ] || printf '[artex-gaps] postgres cluster not initialised - deploy/codespace/pg-up.sh\n'
printf '[artex-gaps] proof rigs: zt_rigs.py is not callable from a worker; the MCP rig server is not built yet\n'
printf '[artex-gaps] docker-in-docker: untested here; the privilege drop above is the isolation path that does not need it\n'
