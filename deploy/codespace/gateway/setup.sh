#!/usr/bin/env bash
# Bring up FreeLLMAPI (the OpenAI-compatible router ARTEX talks to) and apply
# the keyless failover chain. Without this, ARTEX starts with no model.
set -uo pipefail
say() { printf '[gateway] %s\n' "$*"; }
DEST="${GATEWAY_DIR:-$HOME/freellmapi}"
PORT="${GATEWAY_PORT:-3001}"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[ -d "$DEST/.git" ] || git clone --depth 1 https://github.com/tashfeenahmed/freellmapi.git "$DEST" || { say "clone failed"; exit 1; }
cd "$DEST" || exit 1
[ -d node_modules ] || npm install --silent || { say "npm install failed"; exit 1; }

if [ ! -f .env ]; then
  # The gateway seals provider keys with this; losing it invalidates stored keys.
  printf 'ENCRYPTION_KEY=%s\nPORT=%s\n' "$(openssl rand -hex 32)" "$PORT" > .env
  say "wrote .env with a fresh ENCRYPTION_KEY"
fi

pgrep -f 'freellmapi|tsx.*server' >/dev/null || {
  setsid nohup npm run dev > "$DEST/gateway.log" 2>&1 < /dev/null &
  say "starting gateway on 127.0.0.1:$PORT"
}
for i in $(seq 1 60); do curl -fsS -m 2 "http://127.0.0.1:$PORT/v1/models" >/dev/null 2>&1 && break; sleep 2; done

DB="$DEST/server/data/freeapi.db"
[ -f "$DB" ] || { say "no database at $DB - the gateway has not initialised yet"; exit 1; }
sqlite3 "$DB" < "$SRC/chain.sql" && say "chain applied from chain.sql"

# Prove the chain answers, and record which model actually served.
KEYFILE="$HOME/.artex-gateway-key"
if [ ! -f "$KEYFILE" ]; then say "MISSING: unified API key. Create it in the gateway UI, save it to $KEYFILE"; exit 0; fi
curl -fsS -m 90 -H "Authorization: Bearer $(cat "$KEYFILE")" -H 'Content-Type: application/json' \
  -X POST "http://127.0.0.1:$PORT/v1/chat/completions" \
  -d '{"model":"auto:artex","messages":[{"role":"user","content":"Say ok"}],"max_tokens":8}' \
  | jq -r '"served=" + (.model // "?")'
