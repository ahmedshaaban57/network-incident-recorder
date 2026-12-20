"""Shared helpers for the data part: paths, tool lookup, in-process NIR analysis, case records."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from nir import importer, ingest, store, timeline  # noqa: E402

BRANCH, SERVICE = "hard-branch", "hard-svc"


def tool(name):
    return shutil.which(name) or (os.environ.get("NIR_TSHARK") if name == "tshark" else None)


def have_pcap_tools():
    return bool(tool("tshark") and tool("editcap"))


def cache_dir():
    d = os.environ.get("NIR_HARD_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "nir-hard")
    os.makedirs(d, exist_ok=True)
    return d


def case(group, cid, status, detail="", **extra):
    """One result record. status is PASS | FAIL | NOT RUN (NOT RUN always carries the reason in detail)."""
    assert status in ("PASS", "FAIL", "NOT RUN")
    if status == "NOT RUN":
        assert detail, "NOT RUN needs an explicit reason"
    return {"group": group, "id": cid, "status": status, "detail": detail, **extra}


def summarise(cases):
    out = {}
    for c in cases:
        g = out.setdefault(c["group"], {"cases": 0, "pass": 0, "fail": 0, "not_run": 0})
        g["cases"] += 1
        g[{"PASS": "pass", "FAIL": "fail", "NOT RUN": "not_run"}[c["status"]]] += 1
    return out


def analyse_lines(lines, workdir, branch=BRANCH, service=SERVICE, name="x.jsonl"):
    """Import JSONL lines into a fresh in-memory database and return nir.timeline.analyse()."""
    path = os.path.join(workdir, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    conn = store.connect(":memory:")
    try:
        importer.import_file(conn, path)
        return timeline.analyse(conn, branch, service)
    finally:
        conn.close()


def run(cmd, timeout=300, **kw):
    return subprocess.run(cmd, capture_output=True, timeout=timeout, **kw)


def tshark_fields(pcap, fields, display_filter=None, keylog=None, extra=()):
    """Rows of tshark -T fields (tab separated); one list of strings per packet."""
    cmd = [tool("tshark"), "-r", pcap, "-n", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    cmd += list(extra)
    if display_filter:
        cmd += ["-Y", display_filter]
    for f in fields:
        cmd += ["-e", f]
    p = run(cmd)
    rows = []
    for line in p.stdout.decode("utf-8", "replace").splitlines():
        # booleans print as True/False in TShark 4.2 and as 1/0 in other versions: normalise to 1/0
        rows.append([{"True": "1", "False": "0"}.get(c, c) for c in line.split("\t")])
    return rows


def tool_versions():
    v = {"python": sys.version.split()[0]}
    for t, arg in (("tshark", "-v"), ("editcap", "-V"), ("mergecap", "-V"), ("reordercap", "-V"), ("tcpdump", "--version")):
        p = tool(t)
        if not p:
            v[t] = None
            continue
        try:
            out = run([p, arg], timeout=20)
            txt = (out.stdout + out.stderr).decode("utf-8", "replace").strip().splitlines()
            v[t] = txt[0] if txt else "?"
        except Exception as exc:  # noqa: BLE001
            v[t] = f"error: {exc}"
    return v
