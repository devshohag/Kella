#!/bin/sh
set -eu
tools_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${KELLA_CENTRAL_ENV:?Set KELLA_CENTRAL_ENV to the central environment file.}"
compose() { docker compose --env-file "$KELLA_CENTRAL_ENV" -f "$tools_dir/compose.yml" "$@"; }
compose exec -T postgres sh -c 'PGPASSWORD=$POSTGRES_PASSWORD psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1' <<'SQL'
BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '30s';
SET LOCAL TIME ZONE 'UTC';
LOCK TABLE events IN ACCESS EXCLUSIVE MODE;
DO $partitions$
DECLARE
    month_start timestamptz;
    month_end timestamptz;
    partition_name text;
BEGIN
    FOR month_start IN
        SELECT date_trunc('month', now()) + make_interval(months => step)
        FROM generate_series(1, 2) AS step
    LOOP
        month_end := month_start + interval '1 month';
        partition_name := to_char(month_start, '"events_"YYYY_MM');
        IF to_regclass('public.' || partition_name) IS NOT NULL THEN CONTINUE; END IF;
        IF EXISTS (SELECT FROM events_default WHERE "Ts" >= month_start AND "Ts" < month_end) THEN
            RAISE NOTICE 'Future partition % intersects data in events_default and was left unchanged.', partition_name;
            CONTINUE;
        END IF;
        EXECUTE format('CREATE TABLE %I PARTITION OF events FOR VALUES FROM (%L) TO (%L)', partition_name, month_start, month_end);
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', partition_name);
    END LOOP;
END
$partitions$;
COMMIT;
SQL
