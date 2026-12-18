# Kella Lite load test (L9) — 2026-12-17

Script: `lite/loadtest.py` (stdlib Python; k6 was not available in the
sandbox). Re-run instructions are in its docstring.

## Environment — read this before quoting numbers
- Sandbox VM, ~1.5 shared CPU, 6 GB RAM. **Not** a production VPS.
- API in Development mode: **EF Core in-memory store, rule pipeline inside
  the API process**, no Postgres, no NATS, no Worker, no Caddy/TLS.
- One organization with plan limits raised by config; 1,000 enrolled agents;
  each event batch = 1 heartbeat + 9 SSH-failure events; concurrency 50.
- Real launch load is far lighter per agent (heartbeat ~1/min, events only
  on activity), spread across many orgs, on Postgres + separate Worker.

## Results (1,000 agents)
| Phase | n | ok | req/s | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| Enroll (key + enroll) | 1000 | 1000 | 69.2 | 596ms | 2067ms | 3084ms |
| Event batches round 1 | 1000 | 1000 | 34.8 | 1252ms | 2404ms | 2883ms |
| Event batches round 2 | 1000 | 999 | 13.8 | 3227ms | 5614ms | 7336ms |
| Event batches round 3 | 1000 | 1000 | 9.2 | 5380ms | 7795ms | 8809ms |
| Dashboard reads (overview/servers/incidents/plan/monitors) | 200 | 200 | 23.2 | 1578ms | 4130ms | 6318ms |

API process after the run: ~485 MB RSS, CPU-saturated during the run.
One request failed in round 2 (client-side timeout/error under saturation).

## Interpretation
- Correctness held: 1000/1000 enrolled, 2999/3000 batches accepted, all
  dashboard reads OK, incidents were created from the SSH-failure events.
- Latency degrades round over round in this setup. Likely contributors, in
  order: in-memory EF store with no indexes and full-table scans growing
  with 30k events; pipeline (rules/incidents) sharing the API process and
  the sandbox's ~1.5 CPU; single-org contention. These are exactly the
  things production topology (Postgres with indexes/RLS, separate Worker,
  NATS) changes, so **do not extrapolate a servers-per-VPS number from
  this run**.
- Burst math for launch: even at the degraded ~9 batches/s, that is
  ~540 agent-minutes of heartbeat traffic per minute — but p95 latency of
  seconds is not acceptable headroom. The §4 cost estimate (one 4 vCPU/8 GB
  VPS per 1,000–2,000 servers) remains **unverified**.

## Still required before launch (owner machine / staging VPS)
1. Re-run `lite/loadtest.py` against the real compose stack (Postgres +
   NATS + Worker + Caddy) on a 4 vCPU/8 GB VPS, DevOrg off, many orgs.
2. Watch Postgres CPU/IO, Worker lag, disk growth per 1,000 agents/day to
   price retention (14/30/90 days).
3. Only then update §4 of KELLA-LITE-APPSUMO.md with a measured cost.
