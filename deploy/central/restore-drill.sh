#!/bin/sh
set -eu
tools_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${KELLA_CENTRAL_ENV:?Set KELLA_CENTRAL_ENV to the central environment file.}"
[ $# -eq 2 ] || { echo "Usage: $0 BACKUP_DIRECTORY NEW_DRILL_DATABASE" >&2; exit 2; }
source_dir=$1
target=$2
case "$target" in
    kella_restore_*) token=${target#kella_restore_} ;;
    *) echo "The destination must be a new kella_restore_* database." >&2; exit 2 ;;
esac
case "$token" in ''|*[!a-z0-9_]*) echo "Invalid restore drill database name." >&2; exit 2 ;; esac
[ "${#target}" -le 63 ] || exit 2
(cd "$source_dir" && sha256sum -c SHA256SUMS)
compose() { docker compose --env-file "$KELLA_CENTRAL_ENV" -f "$tools_dir/compose.yml" "$@"; }
compose exec -T postgres sh -c 'PGPASSWORD=$POSTGRES_PASSWORD createdb --username="$POSTGRES_USER" "$1"' kella "$target"
restore='PGPASSWORD=$POSTGRES_PASSWORD pg_restore --exit-on-error --single-transaction --no-owner --no-privileges --username="$POSTGRES_USER" --dbname="$1"'
compose exec -T postgres sh -c "$restore" kella "$target" <"$source_dir/database.dump"
compose exec -T postgres sh -c 'PGPASSWORD=$POSTGRES_PASSWORD psql --username="$POSTGRES_USER" --dbname="$1" -v ON_ERROR_STOP=1 -c "SELECT count(*) AS incidents FROM incidents;"' kella "$target"
echo "Restored and checked isolated database $target."
