#!/usr/bin/env bash
# A Postgres cluster in a user-writable directory, no root daemon.
set -euo pipefail
PGBIN="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | tail -1)"
DATA="${ARTEX_PG_DATA:-$HOME/.artex-pg}"
SOCK=/tmp
# Encoding is not cosmetic: an SQL_ASCII cluster cannot store any non-ASCII
# escape inside a jsonb column ("could not be translated to the server's encoding
# SQL_ASCII"), which turns every checkpoint carrying a non-breaking space or a
# U+2028 into a write error. UTF8 from initdb, always.
[ -d "$DATA" ] || "$PGBIN/initdb" -D "$DATA" -U postgres --auth=trust -E UTF8 --locale=C.UTF-8 >/dev/null
"$PGBIN/pg_ctl" -D "$DATA" -o "-k $SOCK -p 5433 -c listen_addresses=" -l "$DATA/server.log" start
for i in $(seq 1 30); do "$PGBIN/pg_isready" -h "$SOCK" -p 5433 >/dev/null 2>&1 && break; sleep 1; done
"$PGBIN/psql" "postgresql://postgres@/postgres?host=$SOCK&port=5433" -tAc \
  "SELECT 1 FROM pg_database WHERE datname='artex'" | grep -q 1 || \
  "$PGBIN/createdb" -h "$SOCK" -p 5433 -U postgres artex
