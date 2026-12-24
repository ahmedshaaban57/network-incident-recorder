#!/usr/bin/env python3
"""Check the two "is the internet itself weak?" answers against known delays and losses.

A client network and a "router + internet" network are joined by lab/tun_netem.py. The far side
answers for the router (10.77.0.2) and for several outside addresses, so a rule on every packet is
a bad Wi-Fi or router, and a rule on every packet that is not to or from the router itself is a bad
line beyond it. Nothing leaves the machine. Needs root, tcpdump, curl.

  python3 lab/network_lab.py live                 the "check my internet now" button (nir/livecheck.py)
  python3 lab/network_lab.py captures [OUT_DIR]   the answer drawn from a capture (nir/network.py)
  python3 lab/network_lab.py split                the wait divided into travel and server time (nir/waiting.py)
  python3 lab/network_lab.py firefox OUT_DIR      a real Firefox HAR and capture of the same page load
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests", "hard")]
import lab_engine  # noqa: E402

ROUTER = lab_engine.SERVER_IP
PUBLIC = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]                      # answered inside the lab only
SITES = [f"203.0.113.{n}" for n in range(1, 7)]                 # documentation addresses (RFC 5737)
ALL, PAST_ROUTER = {}, {"not_ip": ROUTER}

NO_PING_ROUTER = {"name": "router-ignores-ping", "dir": "c2s", "match": {"ip": ROUTER, "proto": "1"}, "loss_pct": 100}
NO_TCP_ROUTER = {"name": "router-closed", "dir": "c2s", "match": {"ip": ROUTER, "proto": "tcp"}, "loss_pct": 100}
NO_PING_OUT = {"name": "outside-ignores-ping", "dir": "c2s", "match": {"not_ip": ROUTER, "proto": "1"}, "loss_pct": 100}


def delay(ms, match=ALL):
    return {"name": f"delay{ms}", "dir": "s2c", "match": match, "delay_ms": ms}


def loss(pct, match=ALL, direction="s2c"):
    return {"name": f"loss{pct}", "dir": direction, "match": match, "loss_pct": pct}


LIVE = [   # name, rules, expected verdict
    ("healthy", [delay(3), delay(25, PAST_ROUTER)], "fine"),
    ("slow-router", [delay(80)], "router"),
    ("lossy-wifi", [delay(3), loss(25)], "router"),
    ("slow-provider", [delay(3), delay(180, PAST_ROUTER)], "beyond"),
    ("lossy-provider", [delay(3), loss(30, PAST_ROUTER)], "beyond"),
    ("both", [delay(80), delay(180, PAST_ROUTER)], "both"),
    ("one-far-server", [delay(3), delay(250, {"ip": "9.9.9.9"})], "fine"),
    ("router-ignores-ping", [delay(3), NO_PING_ROUTER], "fine"),
    ("silent-router-slow-line", [NO_PING_ROUTER, NO_TCP_ROUTER, delay(180, PAST_ROUTER)], "unclear"),
    ("ping-blocked-outside", [delay(3), NO_PING_OUT], "fine"),
    ("ping-blocked-slow-provider", [delay(3), NO_PING_OUT, delay(180, PAST_ROUTER)], "beyond"),
    ("line-down", [delay(3), loss(100, PAST_ROUTER)], "no-internet"),
    ("everything-down", [loss(100)], "offline"),
]
CAPTURES = [   # name, rules, expected verdict
    ("healthy", [delay(25)], "fine"),
    ("slow-everywhere", [delay(220)], "weak"),
    ("loss-everywhere", [delay(25), loss(6)], "weak"),
    ("one-slow-server", [delay(25), delay(300, {"ip": SITES[2]})], "server"),
    ("one-lossy-server", [delay(25), loss(12, {"ip": SITES[2]})], "server"),
    ("slight-loss", [delay(25), loss(0.5)], "fine"),
]


def add_addresses(lab, addresses):
    for a in addresses:
        lab_engine.sh("ip", "-n", lab.sns, "addr", "add", f"{a}/32", "dev", "lo")
    lab_engine.sh("ip", "-n", lab.cns, "route", "add", "default", "via", ROUTER)


def live(only=None) -> int:
    if only is None:   # each scenario in its own process and network, a few at a time
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(5) as pool:
            return sum(pool.map(lambda s: subprocess.run([sys.executable, __file__, "live", s[0]]).returncode, LIVE))
    bad = 0
    # The router's address is given: the lab's TUN device would count as a VPN.
    code = ("import json, sys; sys.path.insert(0, sys.argv[1]); from nir import livecheck as l; c = l.run(l.Route(sys.argv[2], 'wifi'));"
            "print(json.dumps([c.verdict, c.route.gateway] + [[t.address, t.method, t.lost, t.typical] for t in"
            " ([c.router] if c.router else []) + c.outside]))")
    for name, rules, want in [s for s in LIVE if s[0] == only]:
        lab = lab_engine.Lab("tun", {"seed": 7, "rules": rules}, https=False)
        with lab:
            add_addresses(lab, PUBLIC)
            # TCP services the check may fall back to: the router's page, and port 443 outside
            for port in ("80", "443"):
                lab._spawn(lab.sns, sys.executable, os.path.join(ROOT, "lab", "http_server.py"), port, "0.0.0.0")
            lab_engine.time.sleep(0.7)
            p = subprocess.run(["ip", "netns", "exec", lab.cns, sys.executable, "-c", code, ROOT, ROUTER],
                               capture_output=True, text=True, timeout=120)
        lab.cleanup()
        got = json.loads(p.stdout) if p.returncode == 0 else [p.stderr[-400:]]
        bad += got[0] != want
        print("PASS" if got[0] == want else "FAIL", name, "want", want, "got", *got, flush=True)
    return bad


def captures(out_dir=None) -> int:
    from nir import network
    from nir.adapters import pcap
    bad = 0
    for name, rules, want in CAPTURES:
        lab = lab_engine.Lab("tun", {"seed": 11, "rules": rules}, https=False)
        with lab:
            add_addresses(lab, SITES)
            for round_ in range(3):
                urls = [x for a in SITES for x in ("-o", "/dev/null", f"http://{a}:8080/bytes/60000")]
                lab.run_client(["curl", "-s", "--parallel", "--parallel-immediate", "--no-keepalive", *urls], timeout=90)
        small = lab.path("small.pcap")
        subprocess.run(["editcap", "-s", "300", "-F", "pcap", lab.caps["client"], small], check=True, capture_output=True)
        _, meta = pcap.convert(small, "lab", "network")
        net = network.assess([(name, meta["network"])])
        dropped = [r for r in lab.relay_log() if r.get("summary")][0]["dropped"]
        bad += net.verdict != want
        print("PASS" if net.verdict == want else "FAIL", name, "want", want, "got", net.verdict, net.problems,
              f"best trip {net.best_trip:.0f} ms, resent {net.resent}/{net.segments}, relay dropped {dropped}",
              [(s.name or s.address, round(s.trip_min or -1), s.resent, s.segments) for s in net.servers], flush=True)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
            lab_engine.shutil.copy(small, os.path.join(out_dir, name + ".pcap"))
        lab.cleanup()
    return bad


# (name, rules, server's own delay in ms, capture side, wanted status or reason, wanted travel in ms)
DATA = {"proto": "tcp", "min_payload": 1}
SPLIT = [
    ("far-fast", [delay(120)], 0, "client", "estimate", 120),
    ("near-slow", [delay(10)], 400, "client", "estimate", 10),
    ("far-slow", [delay(120)], 400, "client", "estimate", 120),
    ("at-the-server", [delay(120)], 400, "server", "estimate", 0),
    ("lost-syn", [delay(60), {"name": "syn", "dir": "c2s", "match": {"proto": "tcp", "flags": "syn"}, "drop_nth": [1]}], 400, "client",
     "setup_resent", None),
    ("lost-request", [delay(60), {"name": "request", "dir": "c2s", "match": DATA, "drop_nth": [1]}], 400, "client", "resent", None),
    # The way became slower after the connection opened: the receipt shows it, as a range.
    ("slower-request", [delay(60), dict(delay(200), dir="c2s", match=DATA)], 0, "client", "estimate", 60),
    # What no recording at the client can show: the split is wrong here, and the page says it can be.
    ("lost-answer", [delay(60), {"name": "answer", "dir": "s2c", "match": DATA, "drop_nth": [1]}], 400, "client", "estimate", 60),
    ("slower-answer", [delay(60), dict(delay(200), match=DATA)], 400, "client", "estimate", 60),
]


def split(only=None) -> int:
    from nir import store, timeline, waiting
    from nir.adapters import pcap
    from nir.adapters.common import write_jsonl
    from nir.importer import import_file
    if only is None:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(3) as pool:
            return sum(pool.map(lambda s: subprocess.run([sys.executable, __file__, "split", s[0]]).returncode, SPLIT))
    bad = 0
    for name, rules, work, side, want, travel in [s for s in SPLIT if s[0] == only]:
        lab = lab_engine.Lab("tun", {"seed": 5, "rules": rules}, https=False)
        with lab:
            lab.run_client(["curl", "-s", "-m", "10", "-o", "/dev/null", f"http://split.lab.test:8080/delay/{work}"])
        events, _ = pcap.convert(lab.caps[side], "lab", "split")
        with open(lab.path("e.jsonl"), "w", encoding="utf-8") as fh:
            write_jsonl(events, fh, [])
        conn = store.connect(lab.path("e.db"))
        import_file(conn, lab.path("e.jsonl"))
        s = timeline.analyse(conn, "lab", "split").requests[0].phases["app"].split
        conn.close()
        lab.cleanup()
        ok = want in (s.status, s.reason_key) and (travel is None or abs(s.travel_ms - travel) < 8)
        bad += not ok
        print("PASS" if ok else "FAIL", name, f"server really worked {work} ms;", waiting.headline(s), s.trip, flush=True)
    return bad


def firefox(out_dir) -> int:
    """Real Firefox over a line with a 60 ms round trip and a slow DNS answer: do the HAR's timings
    match the packets? (FIREFOX, GECKODRIVER as in lab/browser_h2_h3.sh)"""
    os.makedirs(out_dir, exist_ok=True)
    stem = os.path.abspath(os.path.join(out_dir, "firefox-far"))
    os.environ["LAB_BIND"] = "0.0.0.0"
    lab = lab_engine.Lab("tun", {"seed": 3, "rules": [delay(60), delay(250, {"proto": "udp"})]}, https=False)
    with lab:
        subprocess.run(["sh", os.path.join(ROOT, "lab", "lab_cert.sh"), lab.dir], check=True)
        lab._spawn(lab.sns, "node", os.path.join(ROOT, "lab", "h2_server.mjs"), "8443", lab.path("lab.crt"), lab.path("lab.key"))
        lab_engine.time.sleep(1)
        p = lab.run_client(["node", os.path.join(ROOT, "lab", "browser_page.mjs"), "firefox", "h2",
                            "https://firefox-far.lab.test:8443/page", stem + ".har", lab.dir], timeout=90,
                           env={"SSLKEYLOGFILE": stem + "-keylog.txt"})
        print(p.stdout + p.stderr, end="")
    lab_engine.shutil.copy(lab.caps["client"], stem + ".pcap")
    lab.cleanup()
    return p.returncode


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what not in ("live", "captures", "split", "firefox"):
        sys.exit(__doc__)
    sys.exit(1 if {"live": live, "captures": captures, "split": split, "firefox": firefox}[what](*sys.argv[2:3]) else 0)
