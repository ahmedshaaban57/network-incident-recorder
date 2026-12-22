#!/usr/bin/env python3
"""Userspace netem for kernels without sch_netem: relays raw IPv4 packets between two TUN devices.

One TUN device is created inside the client network namespace (10.77.0.1/30) and one inside the
server namespace (10.77.0.2/30). Everything the client sends to 10.77.0.2 is read from its TUN
device, optionally delayed or dropped according to the rules, and written into the server's TUN
device (and the reverse). Packets of one flow (same direction, protocol, addresses and ports) leave in the order they arrived: a delayed packet holds back
the later packets of its own flow, but not those of other flows (a delayed DNS answer must not hold back a
SYN-ACK; the plan's "order within one direction" is kept per flow for this reason).

Rules file (JSON):
  {"seed": 1, "rules": [
     {"name": "dns300", "dir": "s2c", "match": {"proto": "udp", "sport": 53}, "delay_ms": 300},
     {"name": "syn1",   "dir": "c2s", "match": {"proto": "tcp", "flags": "syn"}, "drop_nth": [1]},
     {"name": "loss5",  "dir": "both", "loss_pct": 5}]}
dir: c2s | s2c | both. A packet gets the sum of the delays of every rule it matches and is dropped
when any matching rule drops it. match keys (all optional, all must hold):
  proto tcp|udp, sport, dport, port (either), not_port (neither), flags syn|synack,
  ip (source or destination address), not_ip (neither),
  min_payload (TCP/UDP payload bytes >=), first_byte (payload[0] == value, e.g. 22 = TLS handshake).
Each rule counts its own matches (drop_nth is 1-based over matches of that rule, per direction).

Every action (delay or drop) is appended to --log as one JSON line (the ground truth); the last
line is a summary with the relay's own latency on packets that got no delay.
Prints READY on stdout when both devices are up. SIGTERM/SIGINT stops it.
"""
import argparse
import fcntl
import heapq
import json
import os
import random
import select
import signal
import struct
import subprocess
import sys
import time

TUNSETIFF = 0x400454CA
IFF_TUN, IFF_NO_PI = 0x0001, 0x1000
CLONE_NEWNET = 0x40000000
C2S, S2C = "c2s", "s2c"


def enter_netns(name):
    fd = os.open(f"/var/run/netns/{name}", os.O_RDONLY)
    try:
        if hasattr(os, "setns"):
            os.setns(fd, CLONE_NEWNET)
        else:  # Python < 3.12
            import ctypes
            if ctypes.CDLL(None, use_errno=True).setns(fd, CLONE_NEWNET) != 0:
                raise OSError(ctypes.get_errno(), "setns failed")
    finally:
        os.close(fd)


def open_tun(ns, ifname):
    """Create TUN device `ifname` inside namespace `ns`; the fd keeps it alive."""
    enter_netns(ns)
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", ifname.encode(), IFF_TUN | IFF_NO_PI))
    os.set_blocking(fd, False)
    return fd


def configure(ns, ifname, cidr):
    for cmd in (["ip", "-n", ns, "addr", "add", cidr, "dev", ifname],
                ["ip", "-n", ns, "link", "set", ifname, "up"]):
        subprocess.run(cmd, check=True)


def parse(pkt):
    """Fields of an IPv4 packet the rules and the log need (None for anything but IPv4)."""
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    ihl, proto = (pkt[0] & 15) * 4, pkt[9]
    info = {"proto": {6: "tcp", 17: "udp"}.get(proto, str(proto)), "src": ".".join(map(str, pkt[12:16])),
            "dst": ".".join(map(str, pkt[16:20])), "sport": None, "dport": None, "flags": "",
            "payload": 0, "first_byte": None}
    total = struct.unpack("!H", pkt[2:4])[0]
    if proto == 6 and len(pkt) >= ihl + 20:
        sport, dport = struct.unpack("!HH", pkt[ihl:ihl + 4])
        off = (pkt[ihl + 12] >> 4) * 4
        info.update(sport=sport, dport=dport, payload=max(0, total - ihl - off), flags=tcp_flags(pkt[ihl + 13]))
        if info["payload"]:
            info["first_byte"] = pkt[ihl + off]
    elif proto == 17 and len(pkt) >= ihl + 8:
        sport, dport = struct.unpack("!HH", pkt[ihl:ihl + 4])
        info.update(sport=sport, dport=dport, payload=max(0, total - ihl - 8))
        if info["payload"]:
            info["first_byte"] = pkt[ihl + 8]
    return info


def tcp_flags(b):
    return "".join(c for bit, c in ((0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A")) if b & bit)


def summary(i):
    s = f"{i['proto']} {i['src']}:{i['sport']}>{i['dst']}:{i['dport']}"
    return s + (f" flags={i['flags']}" if i["flags"] else "") + f" len={i['payload']}"


def matches(m, i):
    if "proto" in m and i["proto"] != m["proto"]:
        return False
    if "sport" in m and i["sport"] != m["sport"]:
        return False
    if "dport" in m and i["dport"] != m["dport"]:
        return False
    if "port" in m and m["port"] not in (i["sport"], i["dport"]):
        return False
    if "not_port" in m and m["not_port"] in (i["sport"], i["dport"]):
        return False
    if "ip" in m and m["ip"] not in (i["src"], i["dst"]):
        return False
    if "not_ip" in m and m["not_ip"] in (i["src"], i["dst"]):
        return False
    if m.get("flags") == "syn" and i["flags"] != "S":
        return False
    if m.get("flags") == "synack" and i["flags"] != "AS":
        return False
    if i["payload"] < m.get("min_payload", 0):
        return False
    return "first_byte" not in m or i["first_byte"] == m["first_byte"]


class Relay:
    def __init__(self, rules, seed, log):
        self.rules, self.rng, self.log = rules, random.Random(seed), log
        self.counts = {}
        self.heaps = {C2S: [], S2C: []}
        self.last_release = {}  # flow -> release time of its latest packet
        self.seq = 0
        self.plain = []  # relay latency (s) of packets that got no delay
        self.forwarded = {C2S: 0, S2C: 0}
        self.dropped = {C2S: 0, S2C: 0}

    def decide(self, d, info):
        """-> (delay_s, dropped, [rule names that acted])."""
        delay, drop, names = 0.0, False, []
        for n, r in enumerate(self.rules):
            if r.get("dir", "both") not in (d, "both") or not matches(r.get("match", {}), info):
                continue
            k = (n, d)
            self.counts[k] = self.counts.get(k, 0) + 1
            hit = False
            if self.counts[k] in r.get("drop_nth", ()):
                drop = hit = True
            if "loss_pct" in r and self.rng.random() * 100 < r["loss_pct"]:
                drop = hit = True
            if r.get("delay_ms"):
                delay += r["delay_ms"] / 1000
                hit = True
            if hit:
                names.append(r["name"])
        return delay, drop, names

    def ingest(self, d, pkt):
        now = time.time()
        info = parse(pkt)
        if info is None:
            return
        delay, drop, names = self.decide(d, info)
        if names:
            self.log_action(now, d, names, "drop" if drop else "delay", delay, info)
        if drop:
            self.dropped[d] += 1
            return
        flow = (d, info["proto"], info["src"], info["dst"], info["sport"], info["dport"])
        release = max(now + delay, self.last_release.get(flow, 0.0))  # keep the order of one flow
        self.last_release[flow] = release
        self.seq += 1
        heapq.heappush(self.heaps[d], (release, self.seq, now, bool(names), pkt))

    def log_action(self, now, d, names, action, delay, info):
        self.log.write(json.dumps({"t": round(now, 6), "dir": d, "rules": names, "action": action,
                                   "delay_ms": round(delay * 1000, 3), "pkt": summary(info)}) + "\n")

    def due(self, d, fd):
        h, now = self.heaps[d], time.time()
        while h and h[0][0] <= now:
            _, _, arrived, acted, pkt = heapq.heappop(h)
            os.write(fd, pkt)
            self.forwarded[d] += 1
            if not acted:
                self.plain.append(time.time() - arrived)

    def next_timeout(self):
        heads = [h[0][0] for h in self.heaps.values() if h]
        return max(0.0, min(heads) - time.time()) if heads else None

    def summary_line(self):
        p = sorted(self.plain)
        pick = lambda q: round(p[min(len(p) - 1, int(q * len(p)))] * 1e6, 1) if p else None
        return {"summary": True, "forwarded": self.forwarded, "dropped": self.dropped,
                "undelayed_relay_latency_us": {"n": len(p), "median": pick(0.5), "p95": pick(0.95), "max": pick(1.0)}}


def run(args):
    spec = json.load(open(args.rules)) if args.rules else {"rules": []}
    fds = {C2S: open_tun(args.client_ns, args.client_if), S2C: open_tun(args.server_ns, args.server_if)}
    configure(args.client_ns, args.client_if, "10.77.0.1/30")
    configure(args.server_ns, args.server_if, "10.77.0.2/30")
    stop = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.append(1))
    with open(args.log, "w", buffering=1) as log:
        relay = Relay(spec.get("rules", []), spec.get("seed", 1), log)
        print("READY", flush=True)
        src_fd = {fds[C2S]: (C2S, fds[S2C]), fds[S2C]: (S2C, fds[C2S])}  # read fd -> (direction, write fd)
        while not stop:
            try:
                ready, _, _ = select.select(list(src_fd), [], [], relay.next_timeout() if relay.next_timeout() is not None else 0.5)
            except InterruptedError:
                continue
            for fd in ready:
                d = src_fd[fd][0]
                while True:
                    try:
                        relay.ingest(d, os.read(fd, 65535))
                    except BlockingIOError:
                        break
            relay.due(C2S, fds[S2C])  # client packets are written into the server TUN
            relay.due(S2C, fds[C2S])
        log.write(json.dumps(relay.summary_line()) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--client-ns", required=True)
    ap.add_argument("--server-ns", required=True)
    ap.add_argument("--client-if", default="nlc0")
    ap.add_argument("--server-if", default="nls0")
    ap.add_argument("--rules", help="rules JSON (default: relay only, no impairment)")
    ap.add_argument("--log", required=True, help="ground-truth JSONL")
    run(ap.parse_args())


if __name__ == "__main__":
    sys.exit(main())
