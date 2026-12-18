#!/usr/bin/env python3
"""Kella Lite end-to-end rehearsal (L11, simulated AppSumo).

Mocks the AppSumo OAuth endpoints locally and drives the real API through:
test webhook -> purchase -> activate -> OAuth callback -> signup -> TOTP ->
enroll agent -> SSH attack events -> incident -> alert channel test ->
upgrade -> deactivate (read-only grace) -> reactivate.

Start the API first (throwaway, in-memory):
  ASPNETCORE_ENVIRONMENT=Development Kella__Edition=Lite Kella__DevOrg__Enabled=false \
  Kella__AppSumo__ApiKey=rehearsal-api-key Kella__AppSumo__ClientId=rehearsal-client \
  Kella__AppSumo__ClientSecret=rehearsal-secret \
  Kella__AppSumo__RedirectUri=http://127.0.0.1:5087/appsumo/callback \
  Kella__AppSumo__BaseUrl=http://127.0.0.1:5099 \
  dotnet backend/src/Kella.Api/bin/Debug/net10.0/Kella.Api.dll --urls http://127.0.0.1:5087
  python3 lite/rehearsal.py

This does NOT verify the real Partner Portal: signature construction and
OAuth field names still need a real test webhook (see REHEARSAL.md).
"""
import argparse, base64, hashlib, hmac, http.cookiejar, json, struct, threading, time
import urllib.request, urllib.error, uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

LICENSE = str(uuid.uuid4())
results = []

def check(name, ok, detail=""):
    results.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")

class MockAppSumo(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._json({"access_token": "mock-token", "refresh_token": "mock-refresh"})
    def do_GET(self):
        self._json({"license_key": LICENSE})

def totp(secret_b32):
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    counter = struct.pack(">Q", int(time.time()) // 30)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:5087")
    ap.add_argument("--api-key", default="rehearsal-api-key")
    ap.add_argument("--mock-port", type=int, default=5099)
    a = ap.parse_args()
    threading.Thread(target=HTTPServer(("127.0.0.1", a.mock_port), MockAppSumo).serve_forever,
                     daemon=True).start()
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar),
                                         urllib.request.HTTPHandler)
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kw): return None
    no_redir = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)

    def call(method, path, body=None, headers=None, raw=False, redirect=True):
        data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(a.base + path, method=method, data=data,
            headers={"Content-Type": "application/json", "X-Kella-Request": "1", **(headers or {})})
        try:
            with (opener if redirect else no_redir).open(req, timeout=20) as r:
                payload = r.read()
                return r.status, (payload if raw else json.loads(payload or b"{}")), r.headers
        except urllib.error.HTTPError as e:
            payload = e.read()
            try: parsed = json.loads(payload or b"{}")
            except Exception: parsed = {"raw": payload.decode(errors="replace")[:200]}
            return e.code, parsed, e.headers

    def webhook(event, tier=2, test=False, sign=True, created=None):
        now = datetime.now(timezone.utc).isoformat()
        body = json.dumps({"license_key": LICENSE, "event": event, "tier": tier,
                           "test": test, "created_at": created or now,
                           "event_timestamp": now, "license_status": "active"}).encode()
        ts = str(int(time.time()))
        sig = hmac.new(a.api_key.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
        return call("POST", "/api/appsumo/webhook", body,
                    {"X-Appsumo-Timestamp": ts,
                     "X-Appsumo-Signature": sig if sign else "0" * 64})

    s, r, _ = webhook("activate", test=True)
    check("test webhook returns 200 success", s == 200 and r.get("success") is True, f"status={s} {r}")
    s, r, _ = webhook("purchase", sign=False)
    check("bad signature rejected", s in (400, 401, 403), f"status={s}")
    s, r, _ = webhook("purchase")
    check("purchase webhook", s == 200 and r.get("success") is True, f"status={s} {r}")
    s, r, _ = webhook("activate")
    check("activate webhook (tier 2)", s == 200, f"status={s} {r}")
    s, r, _ = webhook("activate", created="2026-01-01T00:00:00Z")
    s2, r2, _ = webhook("activate", created="2026-01-01T00:00:00Z")
    check("replayed webhook idempotent", s == 200 and s2 == 200, f"status={s}/{s2}")

    s, r, h = call("GET", "/appsumo/callback?code=mock-code", redirect=False)
    check("OAuth callback -> signup redirect", s in (301, 302, 303, 307, 308)
          and "/signup" in (h.get("Location") or ""), f"status={s} loc={h.get('Location')}")

    email = f"buyer-{uuid.uuid4().hex[:8]}@example.com"
    s, r, _ = call("POST", "/api/appsumo/signup",
                   {"name": "Rehearsal Buyer", "email": email,
                    "password": "rehearsal-password-1", "organizationName": "Rehearsal Co",
                    "licenseKey": LICENSE})
    check("card-free signup attaches license", s in (200, 201), f"status={s} {r}")
    s, r, _ = call("POST", "/api/auth/login", {"email": email, "password": "rehearsal-password-1"})
    check("first login forces TOTP setup", s == 200 and r.get("totpSetupRequired"), f"status={s}")
    setup_token = r.get("setupToken")
    s, r, _ = call("POST", "/api/auth/totp/setup", {"setupToken": setup_token})
    secret = r.get("secret", "")
    check("TOTP secret issued", s == 200 and bool(secret), f"status={s}")
    s, r, _ = call("POST", "/api/auth/totp/enable", {"setupToken": setup_token, "code": totp(secret)})
    check("TOTP enabled, session cookie set", s == 200, f"status={s} {r if s != 200 else ''}")
    s, plan, _ = call("GET", "/api/plan")
    check("plan shows tier 2 limits", s == 200 and plan.get("tier") == 2
          and plan.get("limits", {}).get("servers") == 10, f"status={s} {plan}")

    s, key, _ = call("POST", "/api/servers/enrollment-keys", {})
    check("enrollment key created", s in (200, 201) and "key" in key, f"status={s}")
    s, agent, _ = call("POST", "/api/agent/enroll",
                       {"enrollmentKey": key.get("key"), "hostname": "rehearsal-1",
                        "os": "ubuntu-24.04", "cpuCount": 2, "ramMb": 4096,
                        "publicIp": "203.0.113.10", "agentVersion": "rehearsal"})
    check("agent enrolls", s == 200 and "agentToken" in agent, f"status={s} {agent if s != 200 else ''}")

    now = datetime.now(timezone.utc).isoformat()
    events = [{"id": str(uuid.uuid4()), "ts": now, "module": "server",
               "type": "server.ssh_auth_failed", "severity": "warning",
               "sourceIp": "198.51.100.23", "attrs": {"user": "root"}} for _ in range(30)]
    events.append({"id": str(uuid.uuid4()), "ts": now, "module": "server",
                   "type": "server.heartbeat", "severity": "info", "sourceIp": None,
                   "attrs": {"cpu": "10", "ram": "40", "disk": "50"}})
    s, r, _ = call("POST", "/api/agent/events",
                   {"agentVersion": "rehearsal", "serverId": agent.get("serverId"),
                    "sentAt": now, "events": events},
                   {"Authorization": f"Bearer {agent.get('agentToken')}"})
    check("SSH attack events accepted", s in (200, 202), f"status={s} {r}")
    time.sleep(3)
    s, incidents, _ = call("GET", "/api/incidents")
    items = incidents if isinstance(incidents, list) else incidents.get("items", incidents.get("incidents", []))
    check("incident created from attack", s == 200 and len(items) > 0,
          f"status={s} incidents={len(items) if isinstance(items, list) else incidents}")

    s, chan, _ = call("POST", "/api/settings/alerts/channels",
                      {"kind": "webhook", "name": "rehearsal", "url": "https://example.com/hook",
                       "secret": "rehearsal-hook-secret"})
    check("webhook alert channel created", s in (200, 201), f"status={s} {chan if s >= 300 else ''}")
    if s in (200, 201) and chan.get("id"):
        s, r, _ = call("POST", f"/api/settings/alerts/channels/{chan['id']}/test", {})
        check("alert test-send handled (delivery may fail, pipeline must not)",
              s in (200, 202, 502), f"status={s} {r}")

    s, r, _ = webhook("upgrade", tier=3)
    s2, plan, _ = call("GET", "/api/plan")
    check("upgrade to tier 3 applies", s == 200 and plan.get("tier") == 3, f"webhook={s} plan={plan}")
    s, r, _ = webhook("deactivate", tier=3)
    check("deactivate (refund) webhook", s == 200, f"status={s}")
    s, r, _ = call("POST", "/api/servers/enrollment-keys", {})
    check("dashboard read-only during grace", s == 403, f"status={s} {r}")
    now = datetime.now(timezone.utc).isoformat()
    s, r, _ = call("POST", "/api/agent/events",
                   {"agentVersion": "rehearsal", "serverId": agent.get("serverId"),
                    "sentAt": now, "events": [{"id": str(uuid.uuid4()), "ts": now,
                    "module": "server", "type": "server.heartbeat", "severity": "info",
                    "sourceIp": None, "attrs": {}}]},
                   {"Authorization": f"Bearer {agent.get('agentToken')}"})
    check("agent events still accepted in 7-day grace", s in (200, 202), f"status={s}")
    s, r, _ = webhook("activate", tier=3)
    s2, key2, _ = call("POST", "/api/servers/enrollment-keys", {})
    check("reactivate restores dashboard writes", s == 200 and s2 in (200, 201),
          f"webhook={s} write={s2}")

    passed = sum(1 for _, ok in results if ok)
    print(f"\n{passed}/{len(results)} checks passed")
    raise SystemExit(0 if passed == len(results) else 1)

if __name__ == "__main__":
    main()
