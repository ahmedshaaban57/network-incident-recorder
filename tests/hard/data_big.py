"""Very large capture: >= 300 MB built at run time from time-shifted copies of a lab capture.

Limits (stated before running, not tuned): each stage must finish within 600 s and peak memory
(ru_maxrss of the NIR process tree, from wait4) must stay <= 4 GiB, or the failure must be a clear
one-line message. The child runs under an 8 GiB address-space cap so a runaway cannot take the
machine down; hitting the cap is then reported as what it is (NIR needs more than the cap).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

from .data_common import ROOT, case, have_pcap_tools, run, tool

G = "big-file"
LIMIT_S = 600
LIMIT_RSS_B = 4 << 30
CAP_AS = 8 << 30
PERIOD_S = 20


def build(src, out, doublings, workdir):
    """Double the capture `doublings` times: cur + (cur shifted by 2^i * PERIOD_S) merged chronologically."""
    cur = os.path.join(workdir, "b0.pcap")
    shutil.copyfile(src, cur)
    for i in range(doublings):
        shifted = os.path.join(workdir, f"s{i}.pcap")
        merged = os.path.join(workdir, f"b{i + 1}.pcap")
        p = run([tool("editcap"), "-t", str(PERIOD_S * (2 ** i)), cur, shifted], timeout=1800)
        if p.returncode != 0:
            raise RuntimeError("editcap: " + p.stderr.decode()[:200])
        p = run([tool("mergecap"), "-F", "pcap", "-w", merged, cur, shifted], timeout=1800)
        if p.returncode != 0:
            raise RuntimeError("mergecap: " + p.stderr.decode()[:200])
        os.unlink(cur)
        os.unlink(shifted)
        cur = merged
    os.replace(cur, out)


def timed(cmd, cwd, timeout=LIMIT_S):
    """Run cmd; return (rc, seconds, peak_rss_bytes or None, stdout_tail, stderr_tail, timed_out)."""
    def limit():
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_AS, (CAP_AS, CAP_AS))
        except (ImportError, ValueError, OSError):
            pass
    outp, errp = os.path.join(cwd, "stdout.txt"), os.path.join(cwd, "stderr.txt")
    t0 = time.time()
    with open(outp, "wb") as fo, open(errp, "wb") as fe:
        kw = {"preexec_fn": limit} if os.name == "posix" else {}
        proc = subprocess.Popen(cmd, cwd=cwd, stdout=fo, stderr=fe,
                                env={**os.environ, "PYTHONPATH": ROOT, "PYTHONDONTWRITEBYTECODE": "1"}, **kw)
        timed_out = False
        rss = None
        try:
            if hasattr(os, "wait4"):
                deadline = t0 + timeout
                while True:
                    pid, status, ru = os.wait4(proc.pid, os.WNOHANG)
                    if pid:
                        rc = os.waitstatus_to_exitcode(status)
                        rss = ru.ru_maxrss * 1024   # Linux: KiB
                        break
                    if time.time() > deadline:
                        proc.kill()
                        _, status, ru = os.wait4(proc.pid, 0)
                        rc, timed_out, rss = None, True, ru.ru_maxrss * 1024
                        break
                    time.sleep(0.5)
            else:
                try:
                    rc = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    rc, timed_out = None, True
        finally:
            pass
    secs = time.time() - t0
    tail = lambda p: open(p, "rb").read()[-600:].decode("utf-8", "replace")
    return rc, secs, rss, tail(outp), tail(errp), timed_out


def run_big(workdir, quick=False):
    doublings = 12 if quick else 16
    if not have_pcap_tools() or not tool("mergecap"):
        return [case(G, "big file", "NOT RUN", "tshark/editcap/mergecap not found")], {}
    src = os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap")
    big = os.path.join(workdir, "big.pcap")
    t0 = time.time()
    try:
        build(src, big, doublings, workdir)
    except Exception as exc:  # noqa: BLE001
        return [case(G, "build big capture", "NOT RUN", f"could not build the file: {exc}")], {}
    size = os.path.getsize(big)
    info = {"file_bytes": size, "build_seconds": round(time.time() - t0, 1), "doublings": doublings,
            "requirement_met": size >= 300 * 1024 * 1024, "limits": {"seconds": LIMIT_S, "rss_bytes": LIMIT_RSS_B, "address_space_cap_bytes": CAP_AS}}
    if quick:
        info["note"] = "--quick: scaled down, the >= 300 MB requirement is NOT exercised in this run"
    cases = []
    stages = info["stages"] = {}
    if not quick:   # scaling series on the same traffic, to say how time and memory grow
        info["scaling"] = []
        for d in (8, 9, 10):
            sp = os.path.join(workdir, f"scale{d}.pcap")
            sw = tempfile.mkdtemp(dir=workdir)
            build(src, sp, d, sw)
            shutil.rmtree(sw, ignore_errors=True)
            rc, secs, rss, so, se, to = timed([sys.executable, "-m", "nir", "convert", "pcap", sp, "--branch", "s", "--service", "s",
                                               "--out", os.path.join(workdir, "scale.jsonl")], workdir)
            info["scaling"].append({"doublings": d, "mib": os.path.getsize(sp) / 2**20, "packets": 63 * 2 ** d, "seconds": round(secs, 1),
                                    "rss_gib": (rss or 0) / 2**30, "exit": rc})
            os.unlink(sp)
    out = os.path.join(workdir, "big.jsonl")
    db = os.path.join(workdir, "big.db")

    def stage(name, cmd):
        rc, secs, rss, so, se, to = timed(cmd, workdir)
        stages[name] = {"exit": rc, "seconds": round(secs, 1), "peak_rss_bytes": rss, "timed_out": to, "stderr_tail": se[-300:], "stdout_tail": so[-200:]}
        fails = []
        if to:
            fails.append(f"did not finish within {LIMIT_S} s")
        elif rc != 0:
            msg = se.strip().splitlines()
            if "Traceback" in se:
                fails.append("crashed with a Python traceback: " + (msg[-1][:160] if msg else ""))
            elif not msg:
                fails.append(f"exit {rc} with no message")
            # a clean one-line failure message is allowed by the spec ("or fails with a clear message")
        if rss is not None and rss > LIMIT_RSS_B:
            fails.append(f"peak memory {rss / 2**30:.1f} GiB > 4 GiB")
        mb = f"{size / 2**20:.0f} MB capture, {secs:.0f} s, peak RSS {'n/a' if rss is None else f'{rss / 2**30:.2f} GiB'}"
        cid = f"{name} of {size / 2**20:.0f} MB capture"
        if fails:
            cases.append(case(G, cid, "FAIL", "; ".join(fails) + f" ({mb}, exit {rc})", stage=name))
        elif rc != 0:
            cases.append(case(G, cid, "PASS", f"failed cleanly with message: {se.strip().splitlines()[0][:150]} ({mb})", stage=name))
        else:
            cases.append(case(G, cid, "PASS", mb, stage=name))
        return rc == 0 and not fails

    ok = stage("convert", [sys.executable, "-m", "nir", "convert", "pcap", big, "--branch", "big", "--service", "big", "--out", out])
    if ok and os.path.exists(out):
        info["jsonl_bytes"] = os.path.getsize(out)
        ok = stage("import", [sys.executable, "-m", "nir", "--db", db, "import", out])
    else:
        cases.append(case(G, "import of the converted capture", "NOT RUN", "conversion did not finish, so there is no JSONL to import"))
        ok = False
    if ok:
        stage("summary", [sys.executable, "-m", "nir", "--db", db, "summary", "--branch", "big", "--service", "big"])
    else:
        cases.append(case(G, "summary over the imported capture", "NOT RUN", "an earlier stage did not complete"))
    for f in (big, out, db):
        if os.path.exists(f):
            os.unlink(f)
    return cases, info
