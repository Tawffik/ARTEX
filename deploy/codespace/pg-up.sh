#!/usr/bin/env bash
# A Postgres cluster in a user-writable directory, no root daemon.
set -euo pipefail
PGBIN="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | tail -1)"
DATA="${ARTEX_PG_DATA:-$HOME/.artex-pg}"
SOCK=/tmp
[ -d "$DATA" ] || "$PGBIN/initdb" -D "$DATA" -U postgres --auth=trust >/dev/null
"$PGBIN/pg_ctl" -D "$DATA" -o "-k $SOCK -p 5433 -c listen_addresses=" -l "$DATA/server.log" start
for i in $(seq 1 30); do "$PGBIN/pg_isready" -h "$SOCK" -p 5433 >/dev/null 2>&1 && break; sleep 1; done
"$PGBIN/psql" "postgresql://postgres@/postgres?host=$SOCK&port=5433" -tAc \
  "SELECT 1 FROM pg_database WHERE datname='artex'" | grep -q 1 || \
  "$PGBIN/createdb" -h "$SOCK" -p 5433 -U postgres artex
