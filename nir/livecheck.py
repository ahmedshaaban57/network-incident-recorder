"""The "check my internet now" button: is the slow part before the router, or beyond it?

It runs only when somebody asks for it. For about 12 seconds it sends small ping messages to the
router and to three well-known public DNS servers at the same time, and compares:

  router slow or losing pings               -> Wi-Fi, the cable, or the router itself
  router fine, every outside server is bad  -> beyond the router, usually the internet provider
  router and at least one outside fine      -> the connection is fine right now

Everything outside passes through the router, so its delay and loss are subtracted from theirs.
A device that ignores pings proves nothing by its silence: NIR then times a TCP connection to it,
and if that is silent too it says "cannot tell".

Windows is asked through its own programming interface (iphlpapi.dll: no administrator rights, and
no reading of `ping` output, which Windows prints in its own language). Linux and macOS use an ICMP
socket. Only the standard library is used.
"""
from __future__ import annotations

import errno
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from statistics import median

OUTSIDE = (("1.1.1.1", "Cloudflare"), ("8.8.8.8", "Google"), ("9.9.9.9", "Quad9"))
ROUNDS = 30
INTERVAL_S = 0.4
TIMEOUT_S = 1.0           # a later answer counts as lost
TCP_PORTS = {"router": (80, 443, 53), "outside": (443, 53)}

LOSS_ROUNDS = 3           # this many lost of ROUNDS (10%) is a problem; one or two can be chance
ROUTER_MS = 30.0          # typical answer of a router in the same home is 1 to 10 ms
ROUTER_SPIKE_MS = 100.0   # one answer in ten slower than this
OUTSIDE_MS = 100.0        # typical extra time beyond the router (the limit of the Connecting step)
OUTSIDE_SPIKE_MS = 200.0


@dataclass
class Route:
    gateway: str | None = None
    kind: str = "other"       # wifi | cable | mobile | vpn | other: how this computer reaches the router
    vpn: bool = False         # traffic leaves through a VPN, not straight through the router


@dataclass
class Target:
    address: str
    name: str
    router: bool = False
    method: str = "ping"      # or "tcp"
    times: list = field(default_factory=list)   # one entry a round: milliseconds, or None if lost

    @property
    def answers(self) -> list:
        return [t for t in self.times if t is not None]

    @property
    def silent(self) -> bool:
        return not self.answers

    @property
    def lost(self) -> int:
        return len(self.times) - len(self.answers)

    @property
    def typical(self) -> float | None:
        return median(self.answers) if self.answers else None

    @property
    def slow_tenth(self) -> float | None:
        """Nine answers in ten were at least this fast."""
        a = sorted(self.answers)
        return a[min(len(a) - 1, int(len(a) * 0.9))] if a else None


@dataclass
class Check:
    verdict: str              # fine | router | beyond | both | unclear | offline | no-internet
    route: Route
    router: Target | None
    outside: list
    at: float = 0.0           # when it started (epoch seconds)


def router_bad(t: Target) -> bool:
    return not t.silent and (t.lost >= LOSS_ROUNDS or t.typical >= ROUTER_MS or t.slow_tenth >= ROUTER_SPIKE_MS)


def beyond_bad(t: Target, router: Target | None) -> bool:
    """Is `t` worse than the way to the router explains?"""
    base = router if router is not None and not router.silent else None
    lost = t.lost - (base.lost if base else 0)
    typical = t.typical - (base.typical if base else 0)
    spike = t.slow_tenth - (base.slow_tenth if base else 0)
    return lost >= LOSS_ROUNDS or typical >= OUTSIDE_MS or spike >= OUTSIDE_SPIKE_MS


def decide(route: Route, router: Target | None, outside: list) -> str:
    heard = [t for t in outside if not t.silent]
    silent_router = router is None or router.silent
    if silent_router and not heard:
        return "offline"
    if not heard:
        return "router" if router_bad(router) else "no-internet"
    # One good outside server is enough: the way beyond the router works, the others have their own trouble.
    beyond = all(beyond_bad(t, router) for t in heard)
    if silent_router:
        return "unclear" if beyond else "fine"
    if router_bad(router):
        return "both" if beyond else "router"
    return "beyond" if beyond else "fine"


# ---- measuring -------------------------------------------------------------------------------

def tcp_ms(address: str, port: int) -> float | None:
    """Milliseconds to open a TCP connection (one round trip), or None."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(TIMEOUT_S)
        t0 = time.perf_counter()
        try:
            s.connect((address, port))
        except OSError:
            return None   # a refusal is no measurement: Windows repeats the attempt before it reports one
        return (time.perf_counter() - t0) * 1000


def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


class _SocketPing:
    """ICMP echo through a socket (Linux and macOS)."""

    def __init__(self):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        except OSError:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)   # needs root
        self.id = threading.get_ident() & 0xFFFF
        self.seq = 0

    def __call__(self, address: str) -> float | None:
        self.seq += 1
        payload = struct.pack("!Q", time.perf_counter_ns()) + b"stallmark-check!"
        head = struct.pack("!BBHHH", 8, 0, 0, self.id, self.seq)
        packet = struct.pack("!BBHHH", 8, 0, _checksum(head + payload), self.id, self.seq) + payload
        t0 = time.perf_counter()
        try:
            self.sock.sendto(packet, (address, 0))
            while (left := TIMEOUT_S - (time.perf_counter() - t0)) > 0:
                self.sock.settimeout(left)
                data, peer = self.sock.recvfrom(2048)
                if len(data) >= 28 and data[0] >> 4 == 4:   # raw sockets, and macOS, include the IP header
                    data = data[(data[0] & 15) * 4:]
                if peer[0] == address and data[:1] == b"\0" and data[8:] == payload:
                    return (time.perf_counter() - t0) * 1000
        except OSError:
            pass
        return None

    def close(self):
        self.sock.close()


class _WindowsPing:
    """ICMP echo through iphlpapi.dll, the interface ping.exe itself uses."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes as w
        self.c = ctypes
        self.dll = ctypes.WinDLL("iphlpapi", use_last_error=True)
        self.dll.IcmpCreateFile.restype = w.HANDLE
        self.dll.IcmpCloseHandle.argtypes = [w.HANDLE]
        self.dll.IcmpSendEcho.argtypes = [w.HANDLE, w.DWORD, ctypes.c_void_p, w.WORD, ctypes.c_void_p,
                                          ctypes.c_void_p, w.DWORD, w.DWORD]
        self.dll.IcmpSendEcho.restype = w.DWORD
        self.handle = self.dll.IcmpCreateFile()
        if self.handle in (None, w.HANDLE(-1).value):
            raise OSError("IcmpCreateFile failed")

    def __call__(self, address: str) -> float | None:
        data = b"stallmark-check!"
        reply = self.c.create_string_buffer(256)
        to = struct.unpack("=L", socket.inet_aton(address))[0]
        t0 = time.perf_counter()
        n = self.dll.IcmpSendEcho(self.handle, to, data, len(data), None, reply, len(reply), int(TIMEOUT_S * 1000))
        ms = (time.perf_counter() - t0) * 1000
        # ICMP_ECHO_REPLY begins with: address, status (0 = answered), round trip in whole ms
        source, status = struct.unpack_from("=LL", reply.raw)
        return ms if n and status == 0 and source == to else None

    def close(self):
        self.dll.IcmpCloseHandle(self.handle)


def _pinger():
    try:
        return _WindowsPing() if sys.platform == "win32" else _SocketPing()
    except OSError:
        return None   # not allowed here: TCP is used instead


def _measure(target: Target, start: threading.Barrier, rounds: int, interval: float) -> None:
    """Ping `target` once a round. If it ignores pings, time TCP connections in the rounds instead."""
    ports = TCP_PORTS["router" if target.router else "outside"]
    ping = _pinger()
    try:
        probe = ping
        if ping is None or not any(ping(target.address) is not None for _ in range(2)):
            port = next((p for p in ports if tcp_ms(target.address, p) is not None), None)
            if port is not None:
                target.method = "tcp"
                probe = lambda a: tcp_ms(a, port)  # noqa: E731
        start.wait()
        t0 = time.monotonic()
        for i in range(rounds):
            time.sleep(max(0.0, t0 + i * interval - time.monotonic()))
            target.times.append(probe(target.address) if probe else None)
    except threading.BrokenBarrierError:
        pass
    finally:
        if ping is not None:
            ping.close()


def run(route: Route | None = None, outside=OUTSIDE, rounds: int = ROUNDS, interval: float = INTERVAL_S) -> Check:
    """Measure the router and the outside servers in the same rounds, then decide."""
    at = time.time()
    route = route or find_route()
    router = Target(route.gateway, "router", router=True) if route.gateway else None
    others = [Target(a, n) for a, n in outside]
    targets = ([router] if router else []) + others
    start = threading.Barrier(len(targets), timeout=15)
    threads = [threading.Thread(target=_measure, args=(t, start, rounds, interval), daemon=True) for t in targets]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return Check(decide(route, router, others), route, router, others, at)


# ---- finding the router ----------------------------------------------------------------------

_WINDOWS_KINDS = {71: "wifi", 6: "cable", 243: "mobile", 244: "mobile", 131: "vpn", 53: "vpn", 23: "vpn"}


def pick_route(routes: list, used) -> Route:
    """`routes`: (metric, gateway, interface, kind) of every default route; `used`: the interface
    traffic to the internet really leaves by. The router is the one behind real hardware, also
    when a VPN has taken over the traffic."""
    routes = sorted((r for r in routes if r[1] not in (None, "0.0.0.0")), key=lambda r: r[0])
    real = [r for r in routes if r[3] != "vpn"]
    best = next((r for r in real if r[2] == used), None) or (real[0] if real else None)
    if best is None:
        return Route(None, "vpn" if routes or used is not None else "other", bool(routes))
    return Route(best[1], best[3], used is not None and used != best[2])


def find_route() -> Route:
    try:
        if sys.platform == "win32":
            return _windows_route()
        if sys.platform == "darwin":
            return _mac_route()
        return _linux_route()
    except (OSError, ValueError, struct.error, AttributeError, subprocess.SubprocessError):
        return Route()


def _windows_route() -> Route:
    import ctypes
    from ctypes import wintypes as w
    dll = ctypes.WinDLL("iphlpapi")
    size = w.ULONG(0)
    dll.GetIpForwardTable(None, ctypes.byref(size), False)
    buf = ctypes.create_string_buffer(size.value + 56 * 8)
    size = w.ULONG(len(buf))
    if dll.GetIpForwardTable(buf, ctypes.byref(size), False) != 0:
        raise OSError("GetIpForwardTable failed")
    used = w.DWORD(0)
    target = struct.unpack("=L", socket.inet_aton(OUTSIDE[0][0]))[0]
    known = dll.GetBestInterface(w.DWORD(target), ctypes.byref(used)) == 0

    def kind(index: int) -> str:
        # MIB_IFROW: wchar name[256], then DWORD index, type, ...
        row = ctypes.create_string_buffer(860)
        struct.pack_into("=L", row, 512, index)
        if dll.GetIfEntry(row) != 0:
            return "other"
        return _WINDOWS_KINDS.get(struct.unpack_from("=L", row, 516)[0], "other")
    return pick_route(windows_defaults(buf.raw, kind), used.value if known else None)


def windows_defaults(table: bytes, kind) -> list:
    """Default routes in a MIB_IPFORWARDTABLE: a count, then rows of 14 DWORDs."""
    out = []
    for i in range(struct.unpack_from("=L", table)[0]):
        row = struct.unpack_from("=14L", table, 4 + i * 56)
        dest, mask, hop, index, metric = row[0], row[1], row[3], row[4], row[9]
        if dest == 0 and mask == 0:
            out.append((metric, socket.inet_ntoa(struct.pack("=L", hop)), index, kind(index)))
    return out


def _linux_route(proc: str = "/proc/net/route", sys_net: str = "/sys/class/net") -> Route:
    def kind(name: str) -> str:
        if os.path.isdir(os.path.join(sys_net, name, "wireless")):
            return "wifi"
        try:
            with open(os.path.join(sys_net, name, "type")) as fh:
                return {"1": "cable", "65534": "vpn", "512": "vpn"}.get(fh.read().strip(), "other")
        except OSError:
            return "other"
    routes = []
    with open(proc) as fh:
        for line in fh.read().splitlines()[1:]:
            f = line.split()
            if len(f) >= 8 and int(f[1], 16) == 0 and int(f[7], 16) == 0:
                routes.append((int(f[6]), socket.inet_ntoa(struct.pack("=L", int(f[2], 16))), f[0], kind(f[0])))
    used = None
    try:   # ask the kernel which local address it would use; nothing is sent
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((OUTSIDE[0][0], 53))
            local = s.getsockname()[0]
        used = next((n for _, n in socket.if_nameindex() if _linux_address(n) == local), None)
    except OSError as exc:
        if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH):
            raise
    return pick_route(routes, used)


def _linux_address(name: str) -> str | None:
    import fcntl
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            return socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name.encode()[:15]))[20:24])
        except OSError:
            return None


def _mac_route() -> Route:
    text = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=5).stdout
    gateway = re.search(r"gateway:\s*([\d.]+)", text)
    name = re.search(r"interface:\s*(\w+)", text)
    vpn = bool(name and re.match(r"(utun|ppp|ipsec)", name.group(1)))
    return Route(gateway.group(1) if gateway and not vpn else None, "vpn" if vpn else "other", vpn)
