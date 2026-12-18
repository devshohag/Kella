#!/usr/bin/env python3
"""Kella second-location checker (stdlib only).

Run this on a small host in a different region than the Kella worker so a
monitor-down incident is confirmed from two locations before alerting.

  KELLA_CHECKER_SECRET=<long-random-secret> \
  KELLA_CHECKER_PORT=8791 python3 secondary-checker.py

Put it behind HTTPS (Caddy/nginx) in production; Kella refuses plain HTTP
except on loopback. Requests must carry X-Kella-Timestamp and
X-Kella-Signature = hex HMAC-SHA256(secret, "<timestamp>.<body>").

SSRF posture: the target host is resolved ONCE, every returned address must
be a globally routable unicast address (IPv4-mapped, 6to4, Teredo and NAT64
forms are unwrapped and the embedded IPv4 checked too), and the connection
is made to that validated address directly — DNS is never re-queried at
connect time, so rebinding cannot swap in an internal address. Redirects
are NOT followed; a 3xx is reported as the check result, matching the
central worker. For HTTPS the TLS handshake uses the original hostname for
SNI and certificate verification while connecting to the pinned address.
"""
import hashlib, hmac, ipaddress, json, os, socket, ssl, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

SECRET = os.environ.get("KELLA_CHECKER_SECRET", "")
PORT = int(os.environ.get("KELLA_CHECKER_PORT", "8791"))
LOCATION = os.environ.get("KELLA_CHECKER_LOCATION", "second location")
MAX_BODY = 64 * 1024          # signed request bodies are tiny JSON
MAX_RESPONSE = 256 * 1024     # keyword search window, same as central worker
SOCKET_TIMEOUT = 10


def _embedded_ipv4(ip):
    """IPv4 addresses embedded in transition forms, or []."""
    out = []
    if ip.version != 6:
        return out
    if ip.ipv4_mapped is not None:
        out.append(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        out.append(ip.sixtofour)
    if ip.teredo is not None:
        out.extend(ip.teredo)  # (server, client)
    packed = ip.packed
    # NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48 embed
    # the IPv4 in the last 32 bits; IPv4-compatible ::a.b.c.d likewise.
    if packed[:12] == bytes.fromhex("0064ff9b0000000000000000") or \
       packed[:6] == bytes.fromhex("0064ff9b0001") or \
       packed[:12] == b"\x00" * 12:
        out.append(ipaddress.IPv4Address(packed[12:]))
    return out


def is_public_ip(ip):
    """True only for globally routable unicast addresses.

    is_global alone is not enough: some Python versions call ::7f00:1
    (IPv4-compatible loopback) global, and transition forms can embed a
    private IPv4 inside a global-looking IPv6.
    """
    if not ip.is_global or ip.is_multicast or ip.is_unspecified:
        return False
    return all(v4.is_global and not v4.is_multicast for v4 in _embedded_ipv4(ip))


def resolve_public(host, port):
    """Resolve once; return [(family, sockaddr)] or None if any address is
    non-public (a mixed answer is treated as hostile, not cherry-picked)."""
    if not host or host == "localhost" or host.endswith((".local", ".internal")):
        return None
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return None
    if not infos:
        return None
    out = []
    for family, _type, _proto, _name, sockaddr in infos:
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            return None
        if not is_public_ip(ip):
            return None
        out.append((family, sockaddr))
    return out


def connect_pinned(addresses, timeout=SOCKET_TIMEOUT):
    """Connect to a pre-validated address; never re-resolves the hostname."""
    last = None
    for family, sockaddr in addresses:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            return sock
        except OSError as e:
            last = e
            sock.close()
    raise last or OSError("no address to connect to")


def _read_http(sock):
    """Read one HTTP response (no redirect following). Returns (code, body)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(16384)
        if not chunk:
            break
        buf += chunk
        if len(buf) > 64 * 1024:
            break
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "ignore").split("\r\n")
    parts = lines[0].split() if lines else []
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip().lower()
    if headers.get("transfer-encoding") == "chunked":
        decoded, rest = b"", body
        while len(decoded) < MAX_RESPONSE:
            while b"\r\n" not in rest:
                chunk = sock.recv(16384)
                if not chunk:
                    return code, decoded
                rest += chunk
            size_line, rest = rest.split(b"\r\n", 1)
            try:
                size = int(size_line.split(b";")[0].strip(), 16)
            except ValueError:
                break
            if size == 0:
                break
            while len(rest) < size + 2:
                chunk = sock.recv(16384)
                if not chunk:
                    break
                rest += chunk
            decoded += rest[:size]
            rest = rest[size + 2:]
        return code, decoded[:MAX_RESPONSE]
    length = headers.get("content-length")
    want = min(int(length), MAX_RESPONSE) if length and length.isdigit() else MAX_RESPONSE
    while len(body) < want:
        chunk = sock.recv(16384)
        if not chunk:
            break
        body += chunk
    return code, body[:MAX_RESPONSE]


def http_check(url):
    host = url.hostname or ""
    port = url.port or (443 if url.scheme == "https" else 80)
    addresses = resolve_public(host, port)
    if addresses is None:
        return None  # disallowed target
    sock = connect_pinned(addresses)
    try:
        if url.scheme == "https":
            # Pinned IP for the socket, original hostname for SNI + cert check.
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        path = url.path or "/"
        if url.query:
            path += "?" + url.query
        host_header = f"[{host}]" if ":" in host else host
        if url.port:
            host_header += f":{url.port}"
        sock.sendall((
            f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\n"
            "User-Agent: KellaChecker/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        ).encode("iso-8859-1"))
        return _read_http(sock)
    finally:
        sock.close()


def check(req):
    kind, target = req.get("kind"), req.get("target") or ""
    start = time.time()
    try:
        if kind == "tcp":
            port = int(req.get("port") or 443)
            addresses = resolve_public(target, port)
            if addresses is None:
                return {"ok": False, "error": "Target host is not allowed."}
            connect_pinned(addresses).close()
            return {"ok": True, "latencyMs": int((time.time() - start) * 1000)}
        url = urlparse(target)
        if url.scheme not in ("http", "https") or url.username or not url.hostname:
            return {"ok": False, "error": "Invalid or disallowed URL."}
        got = http_check(url)
        if got is None:
            return {"ok": False, "error": "Invalid or disallowed URL."}
        code, raw = got
        body = raw.decode("utf-8", "ignore")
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
    timeout = SOCKET_TIMEOUT  # a stalled client cannot hold a thread forever

    def do_POST(self):
        # Reject before reading: stale timestamp or oversized/absent length.
        # The HMAC covers the body, so the signature itself can only be
        # checked after a capped, timed read — ThreadingHTTPServer keeps one
        # slow client from blocking every other check meanwhile.
        ts = self.headers.get("X-Kella-Timestamp", "")
        sig = self.headers.get("X-Kella-Signature", "")
        try:
            length = int(self.headers.get("Content-Length") or -1)
            fresh = abs(time.time() - int(ts)) <= 300
        except ValueError:
            length, fresh = -1, False
        if not SECRET or not fresh or length < 0 or length > MAX_BODY:
            return self._send(401, {"ok": False, "error": "Bad signature."})
        self.connection.settimeout(SOCKET_TIMEOUT)
        body = self.rfile.read(length)
        if len(body) != length:
            return self._send(400, {"ok": False, "error": "Truncated body."})
        expected = hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return self._send(401, {"ok": False, "error": "Bad signature."})
        try:
            req = json.loads(body or b"{}")
        except ValueError:
            return self._send(400, {"ok": False, "error": "Bad JSON."})
        result = check(req)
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
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()
