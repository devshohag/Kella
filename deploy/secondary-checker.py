#!/usr/bin/env python3
"""Kella second-location checker (stdlib only).

Run this on a small host in a different region than the Kella worker so a
monitor-down incident is confirmed from two locations before alerting.

  KELLA_CHECKER_SECRET=<same secret as Kella:Monitoring:SecondaryChecker:Secret> \
  KELLA_CHECKER_PORT=8791 python3 secondary-checker.py

Put it behind HTTPS (Caddy/nginx) in production; Kella refuses plain HTTP
except on loopback. Requests must carry X-Kella-Timestamp and
X-Kella-Signature = hex HMAC-SHA256(secret, "<timestamp>.<body>").
Targets resolving to private/reserved addresses are refused.
"""
import hashlib, hmac, ipaddress, json, os, socket, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

SECRET = os.environ.get("KELLA_CHECKER_SECRET", "")
PORT = int(os.environ.get("KELLA_CHECKER_PORT", "8791"))
LOCATION = os.environ.get("KELLA_CHECKER_LOCATION", "second location")


def public_host(host):
    if not host or host == "localhost" or host.endswith((".local", ".internal")):
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        # Same ranges the central worker refuses (MonitorService.IsPrivateOrReserved).
        nets = ("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12",
                "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
                "224.0.0.0/4", "::1/128", "fe80::/10", "fc00::/7", "ff00::/8")
        if any(ip in ipaddress.ip_network(n) for n in nets if ip.version == ipaddress.ip_network(n).version):
            return False
    return bool(infos)


def check(req):
    kind, target = req.get("kind"), req.get("target") or ""
    start = time.time()
    try:
        if kind == "tcp":
            if not public_host(target):
                return {"ok": False, "error": "Target host is not allowed."}
            with socket.create_connection((target, int(req.get("port") or 443)), timeout=10):
                pass
            return {"ok": True, "latencyMs": int((time.time() - start) * 1000)}
        url = urlparse(target)
        if url.scheme not in ("http", "https") or url.username or not public_host(url.hostname or ""):
            return {"ok": False, "error": "Invalid or disallowed URL."}
        request = urllib.request.Request(target, headers={"User-Agent": "KellaChecker/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=10) as resp:
                code, body = resp.status, resp.read(256 * 1024).decode("utf-8", "ignore")
        except urllib.error.HTTPError as e:
            code, body = e.code, ""
        latency = int((time.time() - start) * 1000)
        if code < 200 or code >= 400:
            return {"ok": False, "latencyMs": latency, "statusCode": code, "error": f"HTTP {code}"}
        keyword = req.get("keyword")
        if keyword:
            found = keyword.lower() in body.lower()
            if req.get("keywordMustContain", True) and not found:
                return {"ok": False, "latencyMs": latency, "statusCode": code,
                        "error": f'Keyword not found: "{keyword}"'}
            if not req.get("keywordMustContain", True) and found:
                return {"ok": False, "latencyMs": latency, "statusCode": code,
                        "error": f'Forbidden keyword found: "{keyword}"'}
        threshold = req.get("responseTimeThresholdMs")
        if threshold and latency > threshold:
            return {"ok": False, "latencyMs": latency, "statusCode": code,
                    "error": f"Slow response: {latency} ms (limit {threshold} ms)"}
        return {"ok": True, "latencyMs": latency, "statusCode": code}
    except Exception as e:  # network errors are a failed check, not a crash
        return {"ok": False, "latencyMs": int((time.time() - start) * 1000), "error": str(e)[:300]}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ts = self.headers.get("X-Kella-Timestamp", "")
        sig = self.headers.get("X-Kella-Signature", "")
        expected = hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
        if not SECRET or abs(time.time() - int(ts or 0)) > 300 or not hmac.compare_digest(sig, expected):
            return self._send(401, {"ok": False, "error": "Bad signature."})
        result = check(json.loads(body or b"{}"))
        result["location"] = LOCATION
        self._send(200, result)

    def _send(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    if len(SECRET) < 16:
        raise SystemExit("KELLA_CHECKER_SECRET must be at least 16 characters.")
    print(f"Kella secondary checker ({LOCATION}) on :{PORT}")
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
