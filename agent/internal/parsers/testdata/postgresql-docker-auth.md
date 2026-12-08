The adjacent `postgresql-docker-auth.log` is a captured PostgreSQL 17 stderr record
from an isolated Docker producer on 2026-12-08. It used the default `%m [%p] `
prefix and English messages. The synthetic `kella_fixture` login had no password;
one intentionally invalid SCRAM TCP login produced the sample. No customer
credentials, SQL bodies or production usernames were captured.

The owned fixture ran with no Docker network or published ports and temporary
database storage. Producer setup/capture evidence is retained in the local
`out/db-monitor-20261208/capture-pg-producer.py` operator artifact. Native tagged
tests require an explicitly provisioned `kella-db-auth-fixture-*` producer and
read only its bounded Engine API logs.
