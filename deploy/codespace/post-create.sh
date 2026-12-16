#!/usr/bin/env bash
# One-time setup for a fresh codespace. Idempotent: safe to re-run.
# Installs what the image does not carry, and says what is still missing rather
# than pretending the deployment is complete.
set -uo pipefail

say() { printf '[artex-codespace] %s\n' "$*"; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# 1. ARTEX binary.
if ! command -v artex >/dev/null 2>&1; then
  if [ -x "$ROOT/dist/artex-linux-amd64" ]; then
    sudo install -m 0755 "$ROOT/dist/artex-linux-amd64" /usr/local/bin/artex
    say "installed prebuilt artex $(command -v artex)"
  else
    say "MISSING: no prebuilt binary and no Go toolchain by design. Run scripts/build-release.sh elsewhere and commit dist/."
  fi
else
  say "artex present: $(command -v artex)"
fi

# 2. Scanner release binaries - no Go toolchain needed, and no 1.5 GB module cache.
mkdir -p "$HOME/.local/bin"
fetch_release() { # repo asset_pattern tool
  local repo="$1" pattern="$2" tool="$3"
  command -v "$tool" >/dev/null 2>&1 && { say "$tool present: $($tool -version 2>&1 | head -1)"; return; }
  local url
  url=$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" \
        | jq -r --arg p "$pattern" '.assets[] | select(.name|test($p)) | .browser_download_url' | head -1)
  [ -z "$url" ] && { say "MISSING: $tool (no release asset matched $pattern)"; return; }
  curl -fsSL "$url" -o /tmp/pkg.tgz && tar -xzf /tmp/pkg.tgz -C /tmp && \
    find /tmp -maxdepth 2 -type f -name "$tool" -exec install -m 0755 {} "$HOME/.local/bin/$tool" \; && \
    say "installed $tool: $($HOME/.local/bin/$tool -version 2>&1 | head -1)"
}
fetch_release projectdiscovery/httpx   'linux_amd64' httpx
fetch_release projectdiscovery/nuclei  'linux_amd64' nuclei
fetch_release projectdiscovery/katana  'linux_amd64' katana
fetch_release projectdiscovery/subfinder 'linux_amd64' subfinder
fetch_release hahwul/dalfox            'linux_amd64' dalfox

# 3. Python tools that are cheap and stay small.
python3 -m pip install --user --quiet sqlmap bbot 2>/dev/null && say "sqlmap/bbot: $(~/.local/bin/sqlmap --version 2>&1 | head -1)"

# 4. Postgres: the image installs the server; this starts a cluster owned by the
#    current user so no root daemon is needed at runtime.
if ! pg_isready -h /tmp -p 5433 >/dev/null 2>&1; then
  bash "$ROOT/deploy/codespace/pg-up.sh" && say "postgres on /tmp:5433"
fi

# 5. What is still missing, printed every time so it cannot be forgotten.
bash "$ROOT/deploy/codespace/report-gaps.sh"
