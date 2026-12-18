#!/usr/bin/env python3
"""Kella Lite load test (L9). Stdlib only, no k6 needed.

Simulates enrolled Linux agents sending heartbeat + SSH-failure event batches,
plus dashboard reads. Run against a throwaway Lite instance, e.g.:

  ASPNETCORE_ENVIRONMENT=Development Kella__Edition=Lite \
  Kella__Lite__Tiers__1__Servers=100000 Kella__Lite__Tiers__1__Monitors=100000 \
  Kella__RateLimits__EnrollmentPermitLimit=100000 \
  dotnet backend/src/Kella.Api/bin/Debug/net10.0/Kella.Api.dll --urls http://127.0.0.1:5087
  python3 lite/loadtest.py --agents 1000 --rounds 3 --concurrency 50

Dev mode uses the in-memory store and DevOrg bypass, so numbers are an upper
bound for ingest logic, NOT production Postgres/NATS numbers. See LOAD-TEST.md.
"""
import argparse, concurrent.futures, json, statistics, time, urllib.request, uuid
from datetime import datetime, timezone

def call(base, method, path, body=None, token=None):
    req = urllib.request.Request(base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}"), (time.perf_counter() - t0) * 1000
    except urllib.error.HTTPError as e:
        return e.code, {}, (time.perf_counter() - t0) * 1000
    except Exception:
        return 0, {}, (time.perf_counter() - t0) * 1000

def pct(values, p):
    if not values: return 0.0
    s = sorted(values); return s[min(len(s) - 1, int(len(s) * p / 100))]

def report(name, results, wall):
    lat = [r[2] for r in results]; ok = sum(1 for r in results if 200 <= r[0] < 300)
    print(f"{name}: n={len(results)} ok={ok} err={len(results)-ok} "
          f"rps={len(results)/wall:.1f} p50={pct(lat,50):.0f}ms p95={pct(lat,95):.0f}ms "
          f"p99={pct(lat,99):.0f}ms max={max(lat) if lat else 0:.0f}ms")
    return {"n": len(results), "ok": ok, "rps": round(len(results)/wall, 1),
            "p50": round(pct(lat,50)), "p95": round(pct(lat,95)), "p99": round(pct(lat,99))}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:5087")
    ap.add_argument("--agents", type=int, default=1000)
    ap.add_argument("--rounds", type=int, default=3, help="event batches per agent")
    ap.add_argument("--events-per-batch", type=int, default=10)
    ap.add_argument("--concurrency", type=int, default=50)
    ap.add_argument("--dashboard-reads", type=int, default=200)
    a = ap.parse_args()
    out = {"agents": a.agents, "rounds": a.rounds, "events_per_batch": a.events_per_batch,
           "concurrency": a.concurrency}

    def enroll(i):
        s, key, ms = call(a.base, "POST", "/api/servers/enrollment-keys", {})
        if s >= 300: return (s, None, ms)
        s, resp, ms2 = call(a.base, "POST", "/api/agent/enroll", {
            "enrollmentKey": key["key"], "hostname": f"load-{i}", "os": "ubuntu-24.04",
            "cpuCount": 2, "ramMb": 4096, "publicIp": f"203.0.113.{i % 250 + 1}",
            "agentVersion": "loadtest"})
        return (s, resp if s < 300 else None, ms + ms2)

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(a.concurrency) as ex:
        enrolled = list(ex.map(enroll, range(a.agents)))
    out["enroll"] = report("enroll", [(s, None, ms) for s, _, ms in enrolled], time.perf_counter() - t0)
    agents = [r for _, r, _ in enrolled if r]
    print(f"enrolled agents: {len(agents)}/{a.agents}")

    def batch(agent):
        now = datetime.now(timezone.utc).isoformat()
        events = [{"id": str(uuid.uuid4()), "ts": now, "module": "server",
                   "type": "server.heartbeat", "severity": "info", "sourceIp": None,
                   "attrs": {"cpu": "12", "ram": "40", "disk": "55"}}]
        for j in range(a.events_per_batch - 1):
            events.append({"id": str(uuid.uuid4()), "ts": now, "module": "server",
                           "type": "server.ssh_auth_failed", "severity": "warning",
                           "sourceIp": f"198.51.100.{j + 1}", "attrs": {"user": "root"}})
        return call(a.base, "POST", "/api/agent/events",
                    {"agentVersion": "loadtest", "serverId": agent["serverId"],
                     "sentAt": now, "events": events}, token=agent["agentToken"])

    for rnd in range(a.rounds):
        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(a.concurrency) as ex:
            res = list(ex.map(batch, agents))
        out[f"events_round{rnd+1}"] = report(f"events round {rnd+1}", res, time.perf_counter() - t0)

    paths = ["/api/overview", "/api/servers", "/api/incidents", "/api/plan", "/api/monitors"]
    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(a.concurrency) as ex:
        res = list(ex.map(lambda i: call(a.base, "GET", paths[i % len(paths)]),
                          range(a.dashboard_reads)))
    out["dashboard"] = report("dashboard reads", res, time.perf_counter() - t0)
    print(json.dumps(out))

if __name__ == "__main__":
    main()
