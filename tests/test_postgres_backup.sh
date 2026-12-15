#!/usr/bin/env bash
set -euo pipefail

export POSTGRES_DB=test POSTGRES_USER=test
BACKUP_DIR="$(mktemp -d)"
export BACKUP_DIR
trap 'rm -rf -- "$BACKUP_DIR"' EXIT

pg_dump() {
  printf 'SELECT 1;\n'
  return "$DUMP_EXIT_CODE"
}
export -f pg_dump

script=scripts/backup/postgres_backup.sh
if DUMP_EXIT_CODE=1 bash "$script" --once; then
  echo "En avbruten dump rapporterades som lyckad." >&2
  exit 1
fi
test -z "$(ls -A "$BACKUP_DIR")"

DUMP_EXIT_CODE=0 bash "$script" --once
test "$(gzip -cd "$BACKUP_DIR"/backup-*.sql.gz)" = "SELECT 1;"

# Copyright (c) Liam Suorsa and Mika Suorsa
