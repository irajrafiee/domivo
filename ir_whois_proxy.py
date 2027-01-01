"""NAMGATE IRNIC HTTP gateway. Python 3.9+."""
import datetime
import hmac
import json
import os
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def lookup(domain):
    with socket.create_connection(("whois.nic.ir", 43), timeout=6) as sock:
        sock.sendall((domain + "\r\n").encode("ascii"))
        with sock.makefile("rb") as stream:
            data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("oversized response")
    return parse(domain, data.decode("utf8", "replace"))


def parse(domain, body):
    status, available, expiry = "unknown", None, None
    if re.search(r"(?im)^domain:[ \t]*" + re.escape(domain) + r"\s*$", body):
        status, available = "registered", False
        match = re.search(r"(?im)^expire-date:\s*(\d{4}-\d\d-\d\d)", body)
        if match:
            expiry = datetime.date.fromisoformat(match[1]).isoformat()
    elif re.search(r"(?im)^%?\s*(?:ERROR:101: no entries found|no entries found|no match for [\"']?"
                   + re.escape(domain) + r"[\"']?)[.]?\s*$", body):
        status, available = "available", True
    return dict(domain=domain, status=status, available=available, expire_date=expiry)


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/health":
            return self.reply(200, {"ok": True})
        if path.path != "/check":
            return self.reply(404, {"error": "path"})
        secret = os.getenv("PROXY_SECRET")
        if secret and not hmac.compare_digest(secret.encode(), self.headers.get("X-Proxy-Secret", "").encode()):
            return self.reply(401, {"error": "unauthorized"})
        domain = parse_qs(path.query).get("domain", [""])[0].lower()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ir", domain):
            return self.reply(400, {"error": "invalid domain"})
        try:
            result = lookup(domain)
        except (OSError, ValueError):
            return self.reply(502, parse(domain, ""))
        self.reply(200, result)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.getenv("PORT", "8080"))), Handler).serve_forever()
