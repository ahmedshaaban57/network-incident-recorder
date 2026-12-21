"""Network namespaces, delay engines (userspace TUN relay or real tc netem), servers, captures.

One `Lab` is one repetition: two fresh namespaces (client, server), the engine between them,
DNS/HTTP/HTTPS servers in the server namespace, tcpdump on both sides, then the client command.
Everything is torn down in __exit__. Namespace names start with `nirlab`.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LAB = os.path.join(ROOT, "lab")
SERVER_IP, CLIENT_IP = "10.77.0.2", "10.77.0.1"
CLIENT_IF, SERVER_IF = "nlc0", "nls0"
HTTP_PORT, HTTPS_PORT = 8080, 8443
RESOLV = f"nameserver {SERVER_IP}\noptions timeout:1 attempts:3\n"


class Unsupported(Exception):
    """The chosen engine cannot express the scenario's rules (becomes NOT RUN with this reason)."""


def sh(*cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, capture_output=True, text=True, **kw)


def have_netem():
    """True when the kernel has sch_netem (probe in a throw-away namespace)."""
    name = f"nirlabprobe{os.getpid()}"
    if sh("ip", "netns", "add", name, check=False).returncode:
        return False
    try:
        sh("ip", "-n", name, "link", "set", "lo", "up", check=False)
        r = sh("ip", "netns", "exec", name, "tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", "1ms", check=False)
        return r.returncode == 0
    finally:
        sh("ip", "netns", "delete", name, check=False)


def choose_engine(requested):
    if requested == "auto":
        return "netem" if have_netem() else "tun"
    return requested


class TunEngine:
    name = "tun"

    def __init__(self, lab):
        self.lab, self.proc = lab, None

    def start(self, rules):
        lab = self.lab
        rules_path = os.path.join(lab.dir, "rules.json")
        json.dump(rules, open(rules_path, "w"))
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(LAB, "tun_netem.py"), "--client-ns", lab.cns, "--server-ns", lab.sns,
             "--client-if", CLIENT_IF, "--server-if", SERVER_IF, "--rules", rules_path, "--log", lab.path("relay.jsonl")],
            stdout=subprocess.PIPE, text=True)
        if self.proc.stdout.readline().strip() != "READY":
            raise RuntimeError("tun_netem.py did not become ready")

    def stop(self):
        if self.proc:
            self.proc.send_signal(signal.SIGTERM)
            self.proc.wait(timeout=10)
            self.proc.stdout.close()


class NetemEngine:
    """Real tc netem on a veth pair. Needs a kernel with sch_netem (not available on the cloud
    machine: written for the WSL run, NOT exercised there). Only delay of all packets, delay of
    DNS answers, and random loss are expressible; byte-pattern and Nth-packet rules are not."""
    name = "netem"

    def __init__(self, lab):
        self.lab = lab

    def start(self, rules):
        lab = self.lab
        plans = [self._plan(r) for r in rules.get("rules", [])]
        sh("ip", "link", "add", CLIENT_IF, "netns", lab.cns, "type", "veth", "peer", "name", SERVER_IF, "netns", lab.sns)
        for ns, ifn, ip in ((lab.cns, CLIENT_IF, CLIENT_IP), (lab.sns, SERVER_IF, SERVER_IP)):
            sh("ip", "-n", ns, "addr", "add", f"{ip}/30", "dev", ifn)
            sh("ip", "-n", ns, "link", "set", ifn, "up")
        for ns, ifn, d in ((lab.cns, CLIENT_IF, "c2s"), (lab.sns, SERVER_IF, "s2c")):
            for p in plans:
                if p["dir"] in (d, "both"):
                    self._apply(ns, ifn, p, rules.get("seed", 1))

    def stop(self):
        pass  # namespaces (and the veth pair with them) are deleted by Lab

    @staticmethod
    def _plan(r):
        m = r.get("match", {})
        if r.get("drop_nth") or set(m) - {"proto", "sport", "not_port"}:
            raise Unsupported(f"rule {r['name']}: tc netem cannot match/drop by packet content or count; use --engine tun")
        if m and m != {"proto": "udp", "sport": 53} and m != {"not_port": 53}:
            raise Unsupported(f"rule {r['name']}: filter {m} not implemented for netem")
        return dict(r, only_dns=bool(m) and "sport" in m, except_dns=bool(m) and "not_port" in m)

    def _apply(self, ns, ifn, p, seed):
        opts = []
        if p.get("delay_ms"):
            opts += ["delay", f"{p['delay_ms']}ms"]
        if p.get("loss_pct"):
            opts += ["loss", f"{p['loss_pct']}%"]
        tc = lambda *a: sh("ip", "netns", "exec", ns, "tc", *a)
        if not (p["only_dns"] or p["except_dns"]):
            return tc("qdisc", "add", "dev", ifn, "root", "netem", "seed", str(seed), *opts)
        tc("qdisc", "add", "dev", ifn, "root", "handle", "1:", "prio", "bands", "3", "priomap", *(["2"] * 16))
        tc("qdisc", "add", "dev", ifn, "parent", "1:1", "netem", *opts)
        dns, other = ("1:1", "1:2") if p["only_dns"] else ("1:2", "1:1")
        tc("filter", "add", "dev", ifn, "parent", "1:", "protocol", "ip", "u32", "match", "ip", "protocol", "17", "0xff",
           "match", "ip", "sport", "53", "0xffff", "flowid", dns)
        tc("filter", "add", "dev", ifn, "parent", "1:", "protocol", "ip", "u32", "match", "ip", "protocol", "6", "0xff",
           "flowid", other)


class Lab:
    def __init__(self, engine, rules, https=False):
        self.engine_name, self.rules, self.https = engine, rules, https
        self.tag = f"nirlab{os.getpid()}"
        self.cns, self.sns = self.tag + "c", self.tag + "s"
        self.dir = tempfile.mkdtemp(prefix="nirlab-")
        self.procs, self.engine = [], None

    def path(self, name):
        return os.path.join(self.dir, name)

    def __enter__(self):
        try:
            self._setup()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def _setup(self):
        for ns in (self.cns, self.sns):
            sh("ip", "netns", "add", ns)
            sh("ip", "-n", ns, "link", "set", "lo", "up")
            sh("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1", check=False)  # best effort; the relay drops non-IPv4
        self.engine = (TunEngine if self.engine_name == "tun" else NetemEngine)(self)
        self.engine.start(self.rules)
        self._start_servers()
        self._start_captures()

    def _spawn(self, ns, *cmd, stderr_file=None):
        p = subprocess.Popen(["ip", "netns", "exec", ns, *cmd], stdout=subprocess.DEVNULL, env=dict(os.environ, LAB_NODELAY="1"),
                             stderr=open(stderr_file, "w") if stderr_file else subprocess.DEVNULL, start_new_session=True)
        self.procs.append(p)
        return p

    def _start_servers(self):
        self._spawn(self.sns, sys.executable, os.path.join(LAB, "dns_server.py"), "--port", "53", "--bind", "0.0.0.0",
                    "--answer", SERVER_IP, "--slow-ms", "0")
        self._spawn(self.sns, sys.executable, os.path.join(LAB, "http_server.py"), str(HTTP_PORT), "0.0.0.0")
        if self.https:
            self.crt, key = self.path("lab.crt"), self.path("lab.key")
            sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
               "-subj", "/CN=lab.test", "-addext", "subjectAltName=DNS:*.lab.test", "-keyout", key, "-out", self.crt)
            self._spawn(self.sns, sys.executable, os.path.join(LAB, "https_server.py"), str(HTTPS_PORT), self.crt, key,
                        "--bind", "0.0.0.0", "--slow-tls-ms", "0")
        self._wait_listening()

    def _wait_listening(self):
        want = [f":{HTTP_PORT} ", ":53 "] + ([f":{HTTPS_PORT} "] if self.https else [])
        for _ in range(100):
            out = sh("ip", "netns", "exec", self.sns, "ss", "-H", "-ltun", check=False).stdout
            if all(w in out for w in want):
                return
            time.sleep(0.1)
        raise RuntimeError("lab servers did not start listening")

    def _start_captures(self):
        self.caps = {}
        for side, ns, ifn in (("client", self.cns, CLIENT_IF), ("server", self.sns, SERVER_IF)):
            pcap, err = self.path(f"{side}.pcap"), self.path(f"tcpdump-{side}.log")
            self._spawn(ns, "tcpdump", "-i", ifn, "--immediate-mode", "-U", "-n", "-w", pcap, stderr_file=err)
            self.caps[side] = pcap
            for _ in range(100):
                if os.path.exists(err) and "listening on" in open(err).read():
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError(f"tcpdump on {side} did not start: {open(err).read() if os.path.exists(err) else ''}")

    def run_client(self, argv, env=None, timeout=60):
        """Run argv in the client namespace with a private resolv.conf pointing at the lab DNS server."""
        res = self.path("resolv.conf")
        open(res, "w").write(RESOLV)
        wrapper = 'mount --bind "$1" /etc/resolv.conf && shift && exec "$@"'
        cmd = ["ip", "netns", "exec", self.cns, "unshare", "-m", "sh", "-c", wrapper, "sh", res, *argv]
        base = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}  # the cloud agent proxy must not leak in
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=dict(base, **(env or {})))

    def __exit__(self, *exc):
        time.sleep(0.3)  # let the last packets reach the captures
        for p in self.procs:  # tcpdump flushes its file on SIGTERM
            self._signal(p, signal.SIGTERM)
        for p in self.procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._signal(p, signal.SIGKILL)
        if self.engine:
            self.engine.stop()
        for ns in (self.cns, self.sns):
            sh("ip", "netns", "delete", ns, check=False)

    @staticmethod
    def _signal(p, sig):
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            pass

    def relay_log(self):
        try:
            return [json.loads(l) for l in open(self.path("relay.jsonl"))]
        except FileNotFoundError:
            return []

    def keep(self, dest, names):
        """Copy artifacts out of the temp dir (called before __exit__ deletes nothing; dir removed by cleanup)."""
        os.makedirs(dest, exist_ok=True)
        for n in names:
            if os.path.exists(self.path(n)):
                shutil.copy(self.path(n), dest)

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)
