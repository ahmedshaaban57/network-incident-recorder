"""Pinned public captures: download into the cache, verify SHA-256 against captures.json.

`python3 -m tests.hard.data_captures pin` (re)creates captures.json from the sources below
(trust on first download; review the diff). Captures are never committed.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import sys
import urllib.error
import urllib.request

from .data_common import cache_dir

HERE = os.path.dirname(os.path.abspath(__file__))
JSON = os.path.join(HERE, "captures.json")
WS = "https://raw.githubusercontent.com/wireshark/wireshark/master/test/captures/"
ZK = "https://raw.githubusercontent.com/zeek/zeek/master/testing/btest/Traces/"
LIC = {
    "wireshark": "GPL-2.0-or-later (Wireshark source tree, test/captures; see https://gitlab.com/wireshark/wireshark/-/blob/master/COPYING)",
    "zeek": "BSD-3-Clause (Zeek source tree, testing/btest/Traces; see https://github.com/zeek/zeek/blob/master/COPYING)",
}
# (source, path in that repo, tags)
SOURCES = [
    ("zeek", "http/bro.org.pcap", ["http", "multi-request", "classic-pcap"]),
    ("zeek", "http/get.pcap", ["http"]),
    ("zeek", "http/get-gzip.pcap", ["http"]),
    ("zeek", "http/ctu-62604-80.pcap", ["http"]),
    ("zeek", "http/http-large-gap.pcap", ["http", "gap"]),
    ("zeek", "http/cooper-grill-dvwa.pcapng", ["http", "pcapng"]),
    ("zeek", "http-vlan-0.pcap", ["http", "vlan"]),
    ("zeek", "dns/long-connection.pcap", ["dns", "aaaa"]),
    ("zeek", "dns53.pcap", ["dns"]),
    ("zeek", "ipv6-fragmented-dns.pcap", ["dns", "ipv6"]),
    ("zeek", "ipv6-http-atomic-frag.pcap", ["ipv6", "http"]),
    ("zeek", "tls/chrome-34-google.pcap", ["tls"]),
    ("zeek", "tls/chrome-1250-tls-x25519-kyber.pcap", ["tls", "tls13"]),
    ("zeek", "tls/ecdhe.pcap", ["tls"]),
    ("zeek", "quic/chromium-115.0.5790.110-api-cirrus-com.pcap", ["quic"]),
    ("zeek", "quic/curl-8.1.2-dev-http3-www-google-de.pcap", ["quic"]),
    ("zeek", "quic/firefox-102.13.0esr-blog-cloudflare-com.pcap", ["quic"]),
    ("zeek", "quic/quic_win11_firefox_google.pcap", ["quic"]),
    ("zeek", "quic/quicv2-http3-443.pcap", ["quic"]),
    ("wireshark", "dns-mdns.pcap", ["dns", "aaaa", "ipv6", "tls"]),
    ("wireshark", "challenge01_ooo_stream.pcapng.gz", ["http", "tls", "pcapng", "multi-request", "out-of-order-stream"]),
    ("wireshark", "grpc_web.pcapng.gz", ["http", "ipv6", "pcapng", "multi-request"]),
    ("wireshark", "quic-with-secrets.pcapng", ["quic", "ipv6", "tls", "pcapng", "embedded-keys"]),
    ("wireshark", "tls12-dsb.pcapng", ["tls", "http", "pcapng", "embedded-keys"]),
    ("wireshark", "http2_follow_multistream.pcapng", ["tls", "http2", "pcapng"]),
    ("wireshark", "http-brotli.pcapng", ["http", "pcapng"]),
    ("wireshark", "http-ooo.pcap", ["http", "out-of-order-stream"]),
]


def _name(source, path):
    return ("zeek-" if source == "zeek" else "wireshark-") + path.replace("/", "_")


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(url, dst):
    req = urllib.request.Request(url, headers={"User-Agent": "nir-hard-tests"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dst + ".part", "wb") as out:
        shutil.copyfileobj(r, out)
    os.replace(dst + ".part", dst)


def load():
    with open(JSON, encoding="utf-8") as fh:
        return json.load(fh)["captures"]


def fetch(entry):
    """Return (path or None, reason). Downloads when missing; verifies the pinned SHA-256."""
    d = os.path.join(cache_dir(), "pub")
    os.makedirs(d, exist_ok=True)
    raw = os.path.join(d, entry["name"] + (".gz" if entry["url"].endswith(".gz") else ""))
    if not os.path.exists(raw):
        try:
            _download(entry["url"], raw)
        except (urllib.error.URLError, OSError) as exc:
            return None, f"download of {entry['url']} failed: {exc}"
    if _sha(raw) != entry["sha256"]:
        return None, f"SHA-256 of {entry['name']} differs from the pin in captures.json (file changed upstream or cache damaged)"
    if raw.endswith(".gz"):
        out = raw[:-3]
        if not os.path.exists(out):
            with gzip.open(raw, "rb") as src, open(out, "wb") as dst:
                shutil.copyfileobj(src, dst)
        return out, ""
    return raw, ""


def pin():
    d = os.path.join(cache_dir(), "pub")
    os.makedirs(d, exist_ok=True)
    caps, total = [], 0
    for source, path, tags in SOURCES:
        base = WS if source == "wireshark" else ZK
        url = base + path
        name = _name(source, path)
        dst = os.path.join(d, name + (".gz" if path.endswith(".gz") else ""))
        if not os.path.exists(dst):
            _download(url, dst)
        size = os.path.getsize(dst)
        total += size
        caps.append({"name": name, "url": url, "size": size, "sha256": _sha(dst), "source": source,
                     "license": LIC[source], "tags": tags})
    with open(JSON, "w", encoding="utf-8") as fh:
        json.dump({"note": "Public captures used by tests/hard (never committed; cached in ~/.cache/nir-hard/pub or $NIR_HARD_CACHE). "
                           "Pinned by SHA-256; total download size below.",
                   "total_bytes": total, "captures": caps}, fh, indent=1)
        fh.write("\n")
    print(f"pinned {len(caps)} captures, {total} bytes")


if __name__ == "__main__":
    if sys.argv[1:] == ["pin"]:
        pin()
    else:
        print("usage: python3 -m tests.hard.data_captures pin")
