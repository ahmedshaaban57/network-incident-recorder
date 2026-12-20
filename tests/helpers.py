import json
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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
