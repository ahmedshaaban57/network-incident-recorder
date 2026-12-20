#!/usr/bin/env python3
"""HTTP/1.1 keep-alive server for the capture lab. GET /delay/<ms> waits <ms> before answering; GET /bytes/<n> answers with n bytes (b"x").
Usage: http_server.py [PORT [BIND]]; LAB_NODELAY=1 disables Nagle and coalesces headers + body (hard-test lab)"""
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    if os.environ.get("LAB_NODELAY") == "1":
        # hard-test lab: no Nagle hold-back (a small response would otherwise wait for the ACK of the
        # previous small segment, e.g. a TLS session ticket, one RTT) and headers + body in one write
        disable_nagle_algorithm = True
        wbufsize = 1 << 16

    def do_GET(self):
        ms = 0
        if self.path.startswith("/delay/"):
            ms = int(self.path.split("/")[2])
        time.sleep(ms / 1000)
        if self.path.startswith("/bytes/"):
            body = b"x" * int(self.path.split("/")[2])
        else:
            body = f"ok after {ms} ms, request-id={self.headers.get('X-Request-ID')}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 8080), H).serve_forever()
