import json
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.environ.get("NIR_TSHARK") and not shutil.which("tshark"):
    # Windows: Wireshark is installed but not on PATH. Its other tools (editcap, reordercap) are in the same folder.
    os.environ["PATH"] = os.path.dirname(os.environ["NIR_TSHARK"]) + os.pathsep + os.environ.get("PATH", "")
HAVE_TSHARK = shutil.which("tshark") is not None or bool(os.environ.get("NIR_TSHARK"))


def rea_packets(name):
    """Packets returned by a recorded REA MCP call (docs/evidence/rea-7.1.0/<name>)."""
    with open(os.path.join(ROOT, "docs", "evidence", "rea-7.1.0", name)) as fh:
        d = json.load(fh)
    resp = [m["msg"] for m in d["transcript"] if m["dir"] == "server->client"][-1]
    assert d["server_info"]["version"] == "7.1.0", d["server_info"]
    res = resp["result"]
    sc = res.get("structuredContent") or json.loads(res["content"][0]["text"])
    out = []
    for p in sc["normalized_result"]["packets"]:
        out.append({k: (v[0] if len(v) == 1 else v) for k, v in p.items()})
    return out


def by_frame(packets):
    return {int(p["frame.number"]): p for p in packets}


def rewrite_pcap(source, target, order):
    """Copy a classic pcap. `order` gets the number of packets and returns, for each place in the new
    file, the number (from 1) of the packet to put there. The times stay with the places, so
    swapping two numbers gives a capture in which those packets arrived in the other order."""
    import struct
    with open(source, "rb") as fh:
        data = fh.read()
    end = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    packets, at = [], 24
    while at < len(data):
        size = struct.unpack(end + "I", data[at + 8:at + 12])[0]
        packets.append((data[at:at + 8], data[at + 8:at + 16 + size]))
        at += 16 + size
    with open(target, "wb") as fh:
        fh.write(data[:24])
        for place, n in order(len(packets)):
            fh.write(packets[place - 1][0] + packets[n - 1][1])


def swapped(*pairs):
    """An `order` for rewrite_pcap: each pair of packets changes places."""
    def order(count):
        put = {p: p for p in range(1, count + 1)}
        for a, b in pairs:
            put[a], put[b] = put[b], put[a]
        return put.items()
    return order


def without(*frames):
    """An `order` for rewrite_pcap: these packets are missing."""
    return lambda count: [(p, p) for p in range(1, count + 1) if p not in frames]


def tshark_that(stdout, returncode=0, stderr=""):
    """A stand-in for one TShark run: a real program with this output, error text and exit status."""
    import sys
    from nir.adapters import pcap
    code = f"import sys; sys.stdout.write({stdout!r}); sys.stderr.write({stderr!r}); sys.exit({returncode})"
    return pcap._run([sys.executable, "-c", code])
