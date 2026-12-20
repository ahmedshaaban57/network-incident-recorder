"""Run nir (through its CLI, like a user) over one capture and return what it reports."""
import json
import os
import subprocess
import sys

from .lab_engine import ROOT
from .lab_oracles import PHASES


def nir(args, cwd, timeout=300):
    return subprocess.run([sys.executable, "-m", "nir", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          env=dict(os.environ, PYTHONPATH=ROOT))


def measure(pcap, workdir, service, keylog=None, thresholds=None, tag="nir"):
    """-> dict(ok, error, requests=[...], chosen=<request dict or None>, n_requests, seconds)."""
    os.makedirs(workdir, exist_ok=True)
    jsonl, db = os.path.join(workdir, f"{tag}.jsonl"), os.path.join(workdir, f"{tag}.db")
    if os.path.exists(db):
        os.remove(db)
    conv = ["convert", "pcap", pcap, "--branch", "lab", "--service", service, "--out", jsonl]
    if keylog and os.path.exists(keylog):
        conv += ["--tls-keylog", keylog]
    steps = [conv, ["--db", db, "import", jsonl],
             ["--db", db, "timeline", "--branch", "lab", "--service", service, "--format", "json"]
             + [x for k, v in (thresholds or {}).items() for x in ("--threshold", f"{k}={v}")]]
    for s in steps:
        r = nir(s, workdir)
        if r.returncode:
            return {"ok": False, "error": f"nir {s[0] if s[0] != '--db' else s[2]} exit {r.returncode}: {r.stderr.strip()[-400:]}",
                    "requests": [], "chosen": None, "n_requests": 0}
    doc = json.loads(r.stdout)
    reqs = [summarise(q, jsonl) for q in doc["requests"]]
    return {"ok": True, "error": None, "requests": reqs, "chosen": choose(reqs), "n_requests": len(reqs),
            "thresholds_ms": doc["thresholds_ms"]}


def summarise(q, jsonl):
    phases = {p: {k: q["phases"][p].get(k) for k in ("status", "duration_ms", "slow", "reason", "hint", "disagreement")}
              for p in PHASES}
    details = {p: [] for p in PHASES}
    for e in q["events"]:
        try:
            d = json.loads(e["raw"]).get("detail", "")
        except (ValueError, KeyError):
            d = ""
        details[e["phase"]].append(f"{e['edge']}: {d}")
        if e.get("gap") or '"gap"' in e.get("raw", ""):
            details[e["phase"]].append("GAP " + json.loads(e["raw"]).get("gap", ""))
    return {"request_id": q["request_id"], "delay_phase": q.get("delay_phase"), "finding": q["finding"],
            "phases": phases, "details": details}


def choose(reqs):
    """The request that carries the measured exchange: most observed phases, first on ties."""
    if not reqs:
        return None
    return max(reqs, key=lambda r: sum(p["status"] == "observed" for p in r["phases"].values()))


def duration(req, phase):
    p = req["phases"][phase] if req else None
    return p["duration_ms"] if p and p["status"] == "observed" else None
