"""Build the ready examples of the viewer: fixtures/examples/<key>.pcap and <key>.jsonl.

    python3 tools/make_examples.py            # needs TShark; rewrites the files

Every packet is made up here, with documentation addresses (RFC 5737) and example.com names, so the right
answer of each example is known (tests/test_examples.py checks it). The .jsonl is what `nir convert pcap`
makes of the .pcap: the viewer imports it, so an example also opens on a computer without Wireshark, and
the .pcap can be opened in Wireshark to look at the packets themselves.
"""
from __future__ import annotations

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]

import pcapgen as g  # noqa: E402
from pcapgen import ACK, PSH, SYN  # noqa: E402
from nir.adapters import pcap  # noqa: E402
from nir.adapters.common import write_jsonl  # noqa: E402

OUT = os.path.join(ROOT, "fixtures", "examples")
PC, ROUTER, SITE, DATABASE, PROXY = "192.168.1.20", "192.168.1.1", "203.0.113.10", "192.168.1.30", "192.168.1.5"
FIN, RST = 1, 4
T = 1796896800.0   # 2026-12-10 10:00:00 UTC


def name(host: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode() for x in host.split(".")) + b"\0"


def lookup(t, host, ms, address=SITE, rcode=0, number=1):
    """A question to the DNS server (the router) and its answer `ms` later; None: no answer."""
    out = [(t, g.udp(PC, ROUTER, 50000 + number, 53, g.dns_message(number, False, 0, name=name(host))))]
    if ms is not None:
        m = g.dns_message(number, True, rcode, name=name(host))
        if not rcode:
            m = m[:6] + struct.pack("!H", 1) + m[8:] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes(map(int, address.split(".")))
        out.append((t + ms / 1000, g.udp(ROUTER, PC, 53, 50000 + number, m)))
    return out


class Line:
    """One TCP connection, packet after packet. Times are in ms after the previous packet."""
    def __init__(self, t, server, port, trip=24.0, sport=51000):
        self.t, self.server, self.port, self.sport, self.trip = t, server, port, sport, trip
        self.sent, self.got, self.frames = 100, 500, []

    def client(self, after, data=b"", flags=ACK):
        self.t += after / 1000
        self.frames.append((self.t, g.tcp(PC, self.server, self.sport, self.port, self.sent, self.got if flags != SYN else 0,
                                          flags | (PSH if data else 0), data)))
        self.sent += len(data) + (1 if flags & (SYN | FIN) else 0)
        return self

    def reply(self, after, data=b"", flags=ACK):
        self.t += after / 1000
        self.frames.append((self.t, g.tcp(self.server, PC, self.port, self.sport, self.got, self.sent, flags | (PSH if data else 0), data)))
        self.got += len(data) + (1 if flags & (SYN | FIN) else 0)
        return self

    def open(self):
        return self.client(0, flags=SYN).reply(self.trip, flags=SYN | ACK).client(0.1)

    def ask(self, host, path, rid):
        return self.client(0.5, f"GET {path} HTTP/1.1\r\nHost: {host}\r\nX-Request-ID: {rid}\r\n\r\n".encode()).reply(self.trip)

    def page(self, wait, size=900, parts=1, gap=1.0, status="200 OK"):
        self.reply(wait, f"HTTP/1.1 {status}\r\nContent-Length: {size * parts}\r\n\r\n".encode() + b"x" * size)
        for _ in range(parts - 1):
            self.reply(gap, b"x" * size)
        return self.client(0.2)


def client_hello(host: str) -> bytes:
    n = host.encode()
    sni = struct.pack("!HHHBH", 0, len(n) + 5, len(n) + 3, 0, len(n)) + n
    body = b"\x03\x03" + b"r" * 32 + b"\0\0\2\x13\1\1\0" + struct.pack("!H", len(sni)) + sni
    hello = b"\1" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\3\1" + struct.pack("!H", len(hello)) + hello


def unreachable(t, about, code):
    b = struct.pack("!BBHI", 3, code, 0, 0) + about[14:42]
    return t, g._ip(ROUTER, PC, 1, b[:2] + struct.pack("!H", g._csum(b)) + b[4:])[0]


def visit(t, host, wait, dns=12, rid="page", sport=51000, **page):
    """A whole ordinary visit over http."""
    look = lookup(t, host, dns, number=sport - 50999)
    return look + Line(look[-1][0] + 0.001, SITE, 80, sport=sport).open().ask(host, "/", rid).page(wait, **page).frames


def examples() -> dict:
    shop = "shop.example.com"
    refused = []
    for i in range(6):
        refused += Line(T + i * 20, DATABASE, 5432, trip=0.6, sport=51000 + i).client(0, flags=SYN).reply(0.6, flags=RST | ACK).frames
    secure = lookup(T, "news.example.com", 14)
    secure += Line(T + 0.015, SITE, 443).open().client(0.6, client_hello("news.example.com")).reply(31, flags=RST | ACK).frames
    waiting = lookup(T, shop, 12)
    waiting += Line(T + 0.013, SITE, 80).open().ask(shop, "/checkout", "checkout").frames + lookup(T + 9, "time.example.com", 15, number=9)
    cut = lookup(T, shop, 12) + Line(T + 0.013, SITE, 80).open().ask(shop, "/report", "report").reply(30000, flags=RST | ACK).frames
    proxy = Line(T, PROXY, 3128, trip=0.8).open().client(0.4, f"CONNECT {shop}:443 HTTP/1.1\r\nHost: {shop}:443\r\n\r\n".encode()).reply(0.8)
    proxy.reply(4200, b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n").client(0.2)
    database = Line(T, DATABASE, 3306, trip=0.7).open().reply(1.2, b"\x4a\0\0\0\x0a8.4.0\0" + b"s" * 67).client(0.8, b"login" + b"l" * 60).reply(0.9, b"ok" * 5)
    database.client(1.5, b"SELECT " + b"q" * 80).reply(2600, b"rows" * 200).client(0.2)
    return {
        "slow-server": visit(T, shop, 3180) + visit(T + 8, shop, 140, rid="again", sport=51001),
        "slow-dns": visit(T, shop, 90, dns=2400),
        "slow-download": visit(T, "files.example.com", 60, parts=60, size=1300, gap=55, rid="download"),
        "far-away": Line(T, SITE, 80, trip=640).open().ask(shop, "/", "page").page(20).frames + lookup(T - 0.02, shop, 15),
        "wrong-name": lookup(T, "shpo.example.com", 22, rcode=3),
        "dns-silent": [f for i, s in enumerate((0, 1, 3, 7)) for f in lookup(T + s, shop, None, number=1)],
        "refused": refused,
        "no-way": (lambda syn: [(T, syn), unreachable(T + 0.004, syn, 13), (T + 1, syn), unreachable(T + 1.004, syn, 13)])(
            g.tcp(PC, "198.51.100.7", 51000, 443, 100, 0, SYN)),
        "blocked-https": secure,
        "cut": cut,
        "still-waiting": waiting,
        "proxy": proxy.frames,
        "error-page": visit(T, shop, 85, rid="order", status="503 Service Unavailable"),
        "database": database.frames,
    }


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    os.chdir(OUT)
    for key, frames in examples().items():
        g.write_pcap(key + ".pcap", sorted(frames, key=lambda f: f[0]))
        events, meta = pcap.convert(key + ".pcap", "example", key)
        with open(key + ".jsonl", "w", encoding="utf-8") as fh:
            write_jsonl(events + ([meta["network"]] if meta["network"] else []), fh,
                        ["made-up example, built by tools/make_examples.py; the packets are in " + key + ".pcap"])
        print(key, len(frames), "packets,", len(events), "events")


if __name__ == "__main__":
    main()
