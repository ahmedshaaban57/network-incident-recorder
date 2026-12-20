"""Part `data` of the hard test suite: public captures, honesty tests, fuzzing, very large file.

    python3 -m tests.hard.data_main [--quick] [--out-dir DIR] [--only GROUP[,GROUP]]

Writes <out-dir>/data.json and (next to this file) REPORT_DATA.md. Exit code 0 even when cases FAIL
(failures are results, see the report); non-zero only if the runner itself broke.
"""
from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import time

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    __package__ = "tests.hard"

from . import data_big, data_cli, data_fuzz, data_honesty, data_public
from .data_common import ROOT, case, summarise, tool_versions

HERE = os.path.dirname(os.path.abspath(__file__))
GROUPS = ("cli-edge", "honesty-events", "honesty-packets", "public", "fuzz", "big-file")


def say(msg):
    print(msg, flush=True)


def _fuzz_cases(results, iterations):
    out = []
    for kind, items in results.items():
        for it in items:
            cid = f"{kind} #{it['iteration']}" if it.get("iteration") is not None else kind
            if it["status"] == "NOT RUN":
                out.append(case("fuzz", cid, "NOT RUN", it["reason"], kind=kind))
            else:
                out.append(case("fuzz", cid, it["status"], it.get("reason", it.get("message", "")),
                                kind=kind, mutation=it.get("mutation"), seed_file=it.get("seed_file"), exit=it.get("exit"),
                                site=it.get("site", ""), saved_input=it.get("saved_input", "")))
    return out


def run(args) -> dict:
    quick = bool(getattr(args, "quick", False))
    out_dir = getattr(args, "out_dir", None) or os.path.join(HERE, "results")
    only = set(filter(None, (getattr(args, "only", "") or "").split(",")))
    os.makedirs(out_dir, exist_ok=True)
    work = tempfile.mkdtemp(prefix="nir-hard-data-")
    started = time.time()
    cases, extra = [], {}
    iterations = 20 if quick else 200

    def want(g):
        return not only or g in only

    try:
        if want("cli-edge"):
            say("== cli-edge")
            cases += data_cli.cases(tempfile.mkdtemp(dir=work))
        if want("honesty-events"):
            say("== honesty-events (remove every edge of every fixture)")
            for fx in data_honesty.FIXTURES:
                cases += data_honesty.run_events(fx, tempfile.mkdtemp(dir=work))
        if want("honesty-packets"):
            say("== honesty-packets (editcap deletes SYN-ACK, DNS answer, first response byte, ServerHello)")
            cases += data_honesty.run_packets(tempfile.mkdtemp(dir=work))
        if want("public"):
            say("== public captures")
            cases += data_public.run_all(work)
            lab = os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap")
            cache = os.path.join(os.environ.get("NIR_HARD_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "nir-hard"), "pub")
            from . import data_captures
            by = {c["name"]: c for c in data_captures.load()}
            targets = [("lab-capture", lab)]
            e = by.get("zeek-http_bro.org.pcap")
            if e:
                p, why = data_captures.fetch(e)
                targets.append(("zeek-http_bro.org", p) if p else ("zeek-http_bro.org", None))
            for name, p in targets:
                if p is None:
                    cases.append(case("public-out-of-order", name, "NOT RUN", "capture unavailable"))
                    cases.append(case("public-truncated", name, "NOT RUN", "capture unavailable"))
                    continue
                cases += [dict(c, group="public-out-of-order") for c in data_public.out_of_order_cases(name, p, tempfile.mkdtemp(dir=work))]
                cases += data_public.truncated_cases(name, p, tempfile.mkdtemp(dir=work))
            cases += data_public.ipv6_synth_cases(tempfile.mkdtemp(dir=work))
        if want("fuzz"):
            say(f"== fuzz ({iterations} iterations x {len(data_fuzz.SEEDS)} importer groups)")
            fw = tempfile.mkdtemp(dir=work)
            fz = data_fuzz.run_all(iterations, fw)
            cases += _fuzz_cases(fz, iterations)
            keep = os.path.join(out_dir, "fuzz-failures")
            if os.path.isdir(os.path.join(fw, "_failures")):
                shutil.rmtree(keep, ignore_errors=True)
                shutil.copytree(os.path.join(fw, "_failures"), keep)
                extra["fuzz_failure_inputs"] = keep
            extra["fuzz_iterations"] = iterations
        if want("big-file"):
            say("== big file" + (" (--quick: scaled down)" if quick else ""))
            bw = tempfile.mkdtemp(dir=work)
            c, info = data_big.run_big(bw, quick)
            cases += c
            extra["big_file"] = info
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for c in cases:
        if c["status"] == "NOT RUN":
            say(f"NOT RUN [{c['group']}] {c['id']}: {c['detail']}")
    result = {
        "part": "data", "quick": quick, "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seconds": round(time.time() - started, 1),
        "machine": {"platform": platform.platform(), "cpus": os.cpu_count()},
        "tools": tool_versions(), "summary": summarise(cases), "cases": cases, **extra,
    }
    with open(os.path.join(out_dir, "data.json"), "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1)
    from .data_report import write_report
    write_report(result, os.path.join(HERE, "REPORT_DATA.md"))
    for g, s in result["summary"].items():
        say(f"{g:24s} cases {s['cases']:5d}  pass {s['pass']:5d}  fail {s['fail']:5d}  not run {s['not_run']:4d}")
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m tests.hard.data_main")
    ap.add_argument("--quick", action="store_true", help="20 fuzz iterations and a scaled-down big file")
    ap.add_argument("--out-dir", default=os.path.join(HERE, "results"))
    ap.add_argument("--only", default="", help="comma separated groups: " + ", ".join(GROUPS))
    a = ap.parse_args(argv)
    run(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
