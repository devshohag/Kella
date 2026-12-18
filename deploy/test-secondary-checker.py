#!/usr/bin/env python3
"""Tests for secondary-checker.py — reviewer round-2 SSRF/DoS cases.

Run: python3 deploy/test-secondary-checker.py
No network needed: DNS and sockets are faked where a live target would be
required; address classification uses literal IPs.
"""
import hashlib, hmac, importlib.util, ipaddress, json, os, socket, threading, time
import urllib.request

os.environ["KELLA_CHECKER_SECRET"] = "test-secret-at-least-16-chars"
spec = importlib.util.spec_from_file_location(
    "checker", os.path.join(os.path.dirname(__file__), "secondary-checker.py"))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

failures = []


def expect(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        failures.append(name)


# 1. Address classification: every reviewer case must be refused.
for bad in ["::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.5",
            "198.18.0.1", "198.19.255.1", "240.0.0.1", "127.0.0.1", "10.0.0.5",
            "169.254.169.254", "192.168.1.1", "172.16.0.1", "100.64.0.1",
            "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00::1", "::7f00:1",
            "2002:7f00:1::", "64:ff9b::a9fe:a9fe", "64:ff9b:1::7f00:1",
            "192.0.2.1", "255.255.255.255"]:
    expect(f"refuse {bad}", not checker.is_public_ip(ipaddress.ip_address(bad)))
for good in ["8.8.8.8", "1.1.1.1", "::ffff:8.8.8.8", "2606:4700:4700::1111"]:
    expect(f"allow {good}", checker.is_public_ip(ipaddress.ip_address(good)))

# Literal-IP targets are refused end to end (no connection attempted).
for target in ["http://[::ffff:127.0.0.1]/", "http://[::ffff:169.254.169.254]/latest/meta-data/",
               "http://198.18.0.1/", "http://240.0.0.1/", "http://127.0.0.1/"]:
    r = checker.check({"kind": "http", "target": target})
    expect(f"check refuses {target}", not r["ok"] and "disallowed" in r["error"])

# Mixed DNS answer (one public, one private) is refused, not cherry-picked.
real_gai = socket.getaddrinfo
socket.getaddrinfo = lambda h, p, proto=0: [
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p or 80)),
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p or 80))]
try:
    expect("mixed DNS answer refused", checker.resolve_public("evil.example", 80) is None)
finally:
    socket.getaddrinfo = real_gai

# 2. Redirects are not followed: a 302 to an internal address is the result.
class FakeSock:
    def __init__(self, payload): self.payload, self.sent = payload, b""
    def settimeout(self, t): pass
    def sendall(self, data): self.sent += data
    def recv(self, n):
        chunk, self.payload = self.payload[:n], self.payload[n:]
        return chunk
    def close(self): pass

fake = FakeSock(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\n"
                b"Content-Length: 0\r\n\r\n")
checker.resolve_public = lambda h, p: [(socket.AF_INET, ("93.184.216.34", p))]
checker.connect_pinned = lambda addrs, timeout=10: fake
r = checker.check({"kind": "http", "target": "http://public.example/"})
expect("redirect reported, not followed", r["ok"] and r["statusCode"] == 302)
expect("pinned connect, Host preserved", b"Host: public.example" in fake.sent)

# Chunked body + keyword still work over the pinned socket.
fake = FakeSock(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                b"5\r\nhello\r\n0\r\n\r\n")
checker.connect_pinned = lambda addrs, timeout=10: fake
r = checker.check({"kind": "http", "target": "http://public.example/",
                   "keyword": "hello", "keywordMustContain": True})
expect("chunked keyword check", r["ok"] and r["statusCode"] == 200)

# 3. DoS: a stalled oversized request must not block a signed valid one.
server = checker.ThreadingHTTPServer(("127.0.0.1", 0), checker.Handler)
server.daemon_threads = True
threading.Thread(target=server.serve_forever, daemon=True).start()
port = server.server_address[1]
stall = socket.create_connection(("127.0.0.1", port), timeout=5)
stall.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999\r\n"
               b"X-Kella-Timestamp: %d\r\nX-Kella-Signature: x\r\n\r\n" % int(time.time()))
time.sleep(0.2)  # let the stalled handler park
body = json.dumps({"kind": "http", "target": "http://127.0.0.1/"}).encode()
ts = str(int(time.time()))
sig = hmac.new(checker.SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=body, headers={
    "X-Kella-Timestamp": ts, "X-Kella-Signature": sig, "Content-Type": "application/json"})
start = time.time()
with urllib.request.urlopen(req, timeout=5) as resp:
    payload = json.loads(resp.read())
expect("valid request served while stall parked",
       time.time() - start < 3 and payload["ok"] is False)
# Oversized declared length is rejected without reading the body.
stall.settimeout(3)
expect("oversized rejected fast", b"401" in stall.recv(4096))
stall.close()
server.shutdown()

print(f"\n{len(failures)} failure(s)")
raise SystemExit(1 if failures else 0)
