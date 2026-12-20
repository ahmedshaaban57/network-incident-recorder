#!/usr/bin/env python3
"""Tiny authoritative DNS server for the isolated capture lab (UDP, A/AAAA only).

Behaviour is driven by the first label of the queried name:
  slow-dns*.*    A answer delayed by --slow-ms   (e.g. slow-dns-k6.lab.test)
  drop-first*.*  the first A query for each name is silently dropped (forces a retransmission)
  anything else answered immediately
Every name resolves to --answer (default 127.0.0.1) (A); AAAA gets an empty NOERROR answer.
--bind sets the listen address (default 127.0.0.1; the hard-test lab uses 0.0.0.0 and --answer 10.77.0.2).
"""
import argparse
import socket
import struct
import threading
import time


def parse_question(data):
    i, labels = 12, []
    while data[i]:
        n = data[i]
        labels.append(data[i + 1:i + 1 + n].decode())
        i += n + 1
    qtype, qclass = struct.unpack("!HH", data[i + 1:i + 5])
    return ".".join(labels), qtype, data[12:i + 5]


def answer(data, name, qtype, question, ip="127.0.0.1"):
    qid = data[:2]
    flags = struct.pack("!H", 0x8180 | (data[2] & 0x01) << 8)
    if qtype == 1:
        rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
        counts = struct.pack("!HHHH", 1, 1, 0, 0)
    else:
        rr = b""
        counts = struct.pack("!HHHH", 1, 0, 0, 0)
    return qid + flags + counts + question + rr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--slow-ms", type=int, default=800)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--answer", default="127.0.0.1")
    a = ap.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((a.bind, a.port))
    dropped = set()

    def handle(data, addr):
        name, qtype, question = parse_question(data)
        first = name.split(".")[0]
        if first.startswith("drop-first") and qtype == 1 and name not in dropped:
            dropped.add(name)
            return
        if first.startswith("slow-dns") and qtype == 1:
            time.sleep(a.slow_ms / 1000)
        sock.sendto(answer(data, name, qtype, question, a.answer), addr)

    while True:
        data, addr = sock.recvfrom(4096)
        threading.Thread(target=handle, args=(data, addr), daemon=True).start()


if __name__ == "__main__":
    main()
