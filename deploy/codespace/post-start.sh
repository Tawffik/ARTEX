#!/usr/bin/env bash
# Runs on every codespace start: bring up what the session needs, nothing else.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pg_isready -h /tmp -p 5433 >/dev/null 2>&1 || bash "$ROOT/deploy/codespace/pg-up.sh"
export ARTEX_SKILL_DIR="${ARTEX_SKILL_DIR:-$ROOT/skills}"
export ARTEX_PG_DSN="${ARTEX_PG_DSN:-postgresql://postgres@/artex?host=/tmp&port=5433}"
printf '[artex-codespace] ready. Start the engine with: sudo -E artex -exec-uid 10001 -exec-gid 10001\n'
printf '[artex-codespace] ARTEX_SKILL_DIR=%s\n' "$ARTEX_SKILL_DIR"
