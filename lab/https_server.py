#!/usr/bin/env python3
"""HTTPS/1.1 keep-alive server for the TLS capture lab (lab only; throwaway self-signed cert).

Usage: https_server.py PORT CERT KEY [--bind ADDR]
GET /delay/<ms> waits <ms> before answering (same as http_server.py).
SNI names starting with "slow-tls" make the server pause --slow-tls-ms inside the handshake
(in the SNI callback, i.e. after ClientHello and before ServerHello), so the delay is in TLS.
"""
import argparse
import ssl
import time
from http.server import ThreadingHTTPServer

from http_server import H  # noqa: E402  (same handler as the cleartext lab server)

ap = argparse.ArgumentParser()
ap.add_argument("port", type=int)
ap.add_argument("cert")
ap.add_argument("key")
ap.add_argument("--slow-tls-ms", type=int, default=600)
ap.add_argument("--bind", default="127.0.0.1")
a = ap.parse_args()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(a.cert, a.key)
ctx.set_alpn_protocols(["http/1.1"])


def sni(sock, name, _ctx):
    if name and name.startswith("slow-tls"):
        time.sleep(a.slow_tls_ms / 1000)


ctx.sni_callback = sni
srv = ThreadingHTTPServer((a.bind, a.port), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
