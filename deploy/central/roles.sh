#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 --set=runtime_password="$KELLA_RUNTIME_PASSWORD" <<'SQL'
SELECT 'CREATE ROLE kella_runtime NOLOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kella_runtime') \gexec
SELECT 'CREATE ROLE kella_app LOGIN NOSUPERUSER NOBYPASSRLS' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kella_app') \gexec
SELECT format('ALTER ROLE kella_app PASSWORD %L', :'runtime_password') \gexec
GRANT kella_runtime TO kella_app;
SQL
psql -v ON_ERROR_STOP=1 -f /bootstrap/postgres-runtime-grants.sql
