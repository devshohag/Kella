#!/bin/sh
set -eu
umask 077
tools_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${KELLA_CENTRAL_ENV:?Set KELLA_CENTRAL_ENV to the central environment file.}"
[ $# -eq 1 ] || { echo "Usage: $0 NEW_BACKUP_DIRECTORY" >&2; exit 2; }
output=$1
[ ! -e "$output" ] || { echo "Backup destination already exists." >&2; exit 2; }
mkdir -m 0700 -- "$output"
compose() { docker compose --env-file "$KELLA_CENTRAL_ENV" -f "$tools_dir/compose.yml" "$@"; }
dump='PGPASSWORD=$POSTGRES_PASSWORD pg_dump --format=custom --no-owner --no-privileges --username="$POSTGRES_USER" "$POSTGRES_DB"'
if compose exec -T postgres sh -c "$dump" >"$output/database.partial"; then
    mv -- "$output/database.partial" "$output/database.dump"
else
    rm -f -- "$output/database.partial"
    exit 1
fi
(cd "$output" && sha256sum database.dump > SHA256SUMS)
echo "PostgreSQL backup written to $output."
