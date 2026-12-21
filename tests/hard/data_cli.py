"""Command-line edge cases that are not file contents: missing files, bad option values."""
from __future__ import annotations

import os
import sys
import tempfile

from .data_common import ROOT, case
from .data_fuzz import _run, judge, traceback_site

G = "cli-edge"


def cases(workdir):
    py = sys.executable
    miss = os.path.join(workdir, "does-not-exist")
    ok_curl = os.path.join(ROOT, "evidence", "lab", "curl-lab-001.json")
    ok_prom = os.path.join(ROOT, "evidence", "compare", "bbe-001.prom")
    db = os.path.join(workdir, "e.db")
    base = [py, "-m", "nir", "--db", db]
    conv = lambda kind, f, *x: base + ["convert", kind, f, "--branch", "b", "--service", "s", *x]
    items = [(f"convert {k} on a missing file", conv(k, miss)) for k in ("pcap", "curl", "har", "k6", "blackbox", "zeek", "otel", "sysmon")]
    items += [
        ("convert curl --started-at garbage", conv("curl", ok_curl, "--started-at", "garbage")),
        ("convert curl --started-at ISO without zone", conv("curl", ok_curl, "--started-at", "2026-12-12T01:39:57")),
        ("convert blackbox --started-at ISO (curl accepts ISO)", conv("blackbox", ok_prom, "--started-at", "2026-12-12T01:39:57Z")),
        ("convert blackbox --started-at garbage", conv("blackbox", ok_prom, "--started-at", "garbage")),
        ("convert blackbox without --started-at", conv("blackbox", ok_prom)),
        ("convert zeek on an empty directory", conv("zeek", tempfile.mkdtemp(dir=workdir))),
        ("convert zeek on a file", conv("zeek", ok_curl)),
        ("import a missing file", base + ["import", miss]),
        ("import a directory", base + ["import", workdir]),
        ("add a missing file", base + ["add", miss, "--branch", "b", "--service", "s"]),
        ("add a directory with nothing in it", base + ["add", tempfile.mkdtemp(dir=workdir), "--branch", "b", "--service", "s"]),
        ("timeline --since garbage", base + ["timeline", "--branch", "b", "--service", "s", "--since", "garbage"]),
        ("timeline --since without zone", base + ["timeline", "--branch", "b", "--service", "s", "--since", "2026-12-12T01:39:57"]),
        ("timeline --threshold dns", base + ["timeline", "--branch", "b", "--service", "s", "--threshold", "dns"]),
        ("timeline --threshold dns=abc", base + ["timeline", "--branch", "b", "--service", "s", "--threshold", "dns=abc"]),
        ("timeline --threshold dns=nan", base + ["timeline", "--branch", "b", "--service", "s", "--threshold", "dns=nan"]),
        ("timeline --proximity -5", base + ["timeline", "--branch", "b", "--service", "s", "--proximity", "-5"]),
        ("report --out in a missing directory", base + ["report", "--branch", "b", "--service", "s", "--out", os.path.join(miss, "r.md")]),
        ("convert pcap --out in a missing directory", conv("pcap", os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap"), "--out", os.path.join(miss, "o.jsonl"))),
        ("convert pcap --tls-keylog missing", conv("pcap", os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap"), "--tls-keylog", miss)),
        ("--db in a missing directory", [py, "-m", "nir", "--db", os.path.join(miss, "x.db"), "summary", "--branch", "b", "--service", "s"]),
    ]
    out = []
    for desc, cmd in items:
        rc, o, e = _run(cmd, workdir, timeout=120)
        ok, why = judge("cli", rc, o, e)
        out.append(case(G, desc, "PASS" if ok else "FAIL", (f"exit {rc}; " + (e.strip() or o.strip())[:140].replace("\n", " ")) if ok else why[:240],
                        site=traceback_site(e or o) if not ok else ""))
    return out
