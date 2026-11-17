#!/bin/sh
set -eu
tools_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${KELLA_CENTRAL_ENV:?Set KELLA_CENTRAL_ENV to the central environment file.}"
[ $# -eq 3 ] || [ $# -eq 4 ] || { echo "Usage: $0 ORG_UUID EVENT_DAYS SUMMARY_DAYS [--apply]" >&2; exit 2; }
org=$1
event_days=$2
summary_days=$3
mode=${4:---dry-run}
[ "$mode" = --apply ] || [ "$mode" = --dry-run ] || exit 2
printf '%s\n' "$org" | grep -Eq '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' || exit 2
for days in "$event_days" "$summary_days"; do
    case "$days" in ''|*[!0-9]*) exit 2 ;; esac
    [ "$days" -ge 7 ] && [ "$days" -le 3650 ] || exit 2
done
apply=false
[ "$mode" != --apply ] || apply=true

compose() { docker compose --env-file "$KELLA_CENTRAL_ENV" -f "$tools_dir/compose.yml" "$@"; }
set -- -v organization="$org" -v event_days="$event_days" -v summary_days="$summary_days" -v apply="$apply"
compose exec -T postgres sh -c 'PGPASSWORD=$POSTGRES_PASSWORD psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 "$@"' kella "$@" <<'SQL'
BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '60s';
SELECT count(*) AS eligible_events
FROM events e
WHERE e."OrganizationId" = :'organization'::uuid
  AND e."Ts" < now() - make_interval(days => :event_days)
  AND NOT EXISTS (
    SELECT FROM event_receipts r
    WHERE r."OrganizationId" = e."OrganizationId" AND r."Id" = e."Id" AND r."ProcessedAt" IS NULL
  );
SELECT count(*) AS eligible_summary_rows
FROM report_summary_deliveries
WHERE "OrganizationId" = :'organization'::uuid
  AND "CreatedAt" < now() - make_interval(days => :summary_days)
  AND "Status" NOT IN ('pending', 'sending');
\if :apply
WITH eligible AS (
  SELECT e."Id", e."Ts"
  FROM events e
  WHERE e."OrganizationId" = :'organization'::uuid
    AND e."Ts" < now() - make_interval(days => :event_days)
    AND NOT EXISTS (
      SELECT FROM event_receipts r
      WHERE r."OrganizationId" = e."OrganizationId" AND r."Id" = e."Id" AND r."ProcessedAt" IS NULL
    )
  ORDER BY e."Ts", e."Id" LIMIT 5000
)
DELETE FROM events e USING eligible old
WHERE e."Id" = old."Id" AND e."Ts" = old."Ts" AND e."OrganizationId" = :'organization'::uuid;
WITH eligible AS (
  SELECT "Id" FROM report_summary_deliveries
  WHERE "OrganizationId" = :'organization'::uuid
    AND "CreatedAt" < now() - make_interval(days => :summary_days)
    AND "Status" NOT IN ('pending', 'sending')
  ORDER BY "CreatedAt", "Id" LIMIT 5000
)
DELETE FROM report_summary_deliveries d USING eligible old
WHERE d."Id" = old."Id" AND d."OrganizationId" = :'organization'::uuid;
COMMIT;
\else
ROLLBACK;
\endif
SQL
