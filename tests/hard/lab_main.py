"""Part `lab`: known-answer scenarios through the delay engine, compared with independent oracles."""
import json
import os
import shutil
import statistics
import sys
import time

from . import lab_judge, lab_nir, lab_oracles as oracles
from .lab_engine import ROOT, Lab, Unsupported, choose_engine, have_netem
from .lab_scenarios import SCENARIOS

CHROME_JS = os.path.join(ROOT, "lab", "chrome_lab.mjs")
PHASES = oracles.PHASES


def missing_tools():
    return [t for t in ("tshark", "tcpdump", "curl", "ip", "unshare", "openssl") if not shutil.which(t)]


def curl_argv(scn, lab, url, rid):
    argv = ["curl", "-s", "--noproxy", "*", "--http1.1", "-o", "/dev/null", "-H", f"X-Request-ID: {rid}", "-w", "%{json}"]
    if scn.https:
        argv += ["--cacert", lab.crt]
    return argv + [url]


def run_client(scn, lab, client, rep):
    host = f"{scn.id}-{client}-{rep}.lab.test"
    url = f"{'https' if scn.https else 'http'}://{host}:{8443 if scn.https else 8080}{scn.path}"
    env = {"SSLKEYLOGFILE": lab.path("keys.txt")} if scn.keylog else {}
    if client == "curl":
        res = lab.run_client(curl_argv(scn, lab, url, f"{scn.id}-{rep}"), env=env)
    else:
        env["HOME"] = lab.path("chrome-home")
        os.makedirs(env["HOME"], exist_ok=True)
        argv = ["node", CHROME_JS, url, lab.path("chrome.har")] + (["--insecure"] if scn.https else [])
        res = lab.run_client(argv, env=env, timeout=120)
    return res, url


def one_run(scn, client, rep, engine, base, out_dir, quick):
    """One repetition -> result dict (status PASS/FAIL/NOT RUN)."""
    rec = {"scenario": scn.id, "client": client, "rep": rep, "engine": engine, "status": None, "checks": [],
           "reason": None, "root_cause_guess": None}
    try:
        rules = scn.rule_set(rep)
        lab = Lab(engine, rules, https=scn.https)
        with lab:
            res, url = run_client(scn, lab, client, rep)
        return finish(rec, scn, client, rep, lab, res, url, base, out_dir)
    except Unsupported as e:
        return dict(rec, status="NOT RUN", reason=str(e))
    finally:
        if "lab" in locals():
            lab.cleanup()


def finish(rec, scn, client, rep, lab, res, url, base, out_dir):
    art = os.path.join(out_dir, "lab", f"{scn.id}-{client}-{rep}")
    shutil.rmtree(art, ignore_errors=True)
    lab.keep(art, ["client.pcap", "server.pcap", "relay.jsonl", "chrome.har", "keys.txt", "rules.json"])
    rec.update(url=url, client_rc=res.returncode, client_stderr=res.stderr.strip()[-300:], artifacts=os.path.relpath(art, ROOT))
    relay = lab.relay_log()
    rec["relay_summary"] = next((r for r in relay if r.get("summary")), None)
    rec["relay_actions"] = sum(1 for r in relay if not r.get("summary"))
    keylog = os.path.join(art, "keys.txt") if scn.keylog else None
    cpcap, spcap = os.path.join(art, "client.pcap"), os.path.join(art, "server.pcap")
    if client == "curl" and res.returncode == 0:
        rec["curl"], rec["curl_extra"] = oracles.curl_measure(res.stdout.strip())
    if client == "chrome":
        rec["har"], rec["har_extra"] = oracles.har_measure(os.path.join(art, "chrome.har"), url.split("/")[2]) \
            if os.path.exists(os.path.join(art, "chrome.har")) else ({}, {"entries": 0})
    rec["tshark"], rec["tshark_extra"] = oracles.tshark_measure(cpcap, keylog)
    rec["tshark_server_extra"] = oracles.tshark_measure(spcap, keylog)[1] if scn.server_nir else {}
    rec["nir"] = lab_nir.measure(cpcap, os.path.join(art, "nir"), scn.id, keylog, scn.thresholds)
    rec["nir_server"] = lab_nir.measure(spcap, os.path.join(art, "nir"), scn.id, keylog, scn.thresholds, tag="nir-server") if scn.server_nir else None
    rec["zeek"], zreason = oracles.zeek_run(cpcap, os.path.join(art, "zeek"))
    rec["suricata"], sreason = oracles.suricata_run(cpcap, os.path.join(art, "suricata"))
    reasons = [("zeek", zreason), ("suricata", sreason)]
    if scn.server_nir:  # loss is invisible in the client capture: ask Zeek/Suricata about the server side too
        rec["zeek_server"], zr = oracles.zeek_run(spcap, os.path.join(art, "zeek-server"))
        rec["suricata_server"], sr = oracles.suricata_run(spcap, os.path.join(art, "suricata-server"))
        reasons += [("zeek_server", zr), ("suricata_server", sr)]
    rec["oracle_not_run"] = {k: v for k, v in reasons if v}
    return judge_run(rec, scn, client, base)


def judge_run(rec, scn, client, base):
    rec["base"] = base
    if client == "chrome" and rec.get("client_rc") != 0:
        rec["checks"] = [lab_judge.check("client_ran", False, f"chrome exit {rec['client_rc']}: {rec['client_stderr']}")]
    elif client == "curl" and rec.get("client_rc") != 0 and scn.id != "loss5":
        rec["checks"] = [lab_judge.check("client_ran", False, f"curl exit {rec['client_rc']}: {rec['client_stderr']}")]
    else:
        rec["checks"] = lab_judge.judge(scn, rec)
    rec["disagreements"] = oracle_disagreements(rec)
    rec["status"] = "PASS" if all(c["ok"] for c in rec["checks"]) else "FAIL"
    rec.pop("base")
    return rec


def oracle_disagreements(rec):
    """Where nir and curl/HAR differ by more than max(15 ms, 10 %) (different clocks: process vs wire)."""
    req = rec["nir"]["chosen"]
    other = rec.get("curl") or rec.get("har") or {}
    name = "curl" if rec.get("curl") else "har"
    out = []
    for p in PHASES:
        n, o = lab_nir.duration(req, p) if req else None, other.get(p)
        if n is None or o is None:
            if (n is None) != (o is None):
                out.append({"phase": p, "oracle": name, "nir": n, "value": o, "note": "only one of them has a number"})
        elif abs(n - o) > lab_judge.tol(max(n, o)):
            out.append({"phase": p, "oracle": name, "nir": round(n, 3), "value": round(o, 3), "note": "differ by more than max(15 ms, 10%)"})
    return out


def base_overhead(runs):
    """Median TShark phase durations and the relay's own packet latency over the `base` curl runs."""
    ok = [r for r in runs if r["scenario"] == "base" and r["client"] == "curl" and r.get("tshark")]
    phases = {p: statistics.median(r["tshark"][p] for r in ok if r["tshark"][p] is not None)
              for p in PHASES if any(r["tshark"][p] is not None for r in ok)}
    lat = [r["relay_summary"]["undelayed_relay_latency_us"] for r in ok if r.get("relay_summary")]
    return {"phases_ms": phases, "relay_latency_us_median": statistics.median(l["median"] for l in lat) if lat else None,
            "relay_latency_us_p95_max": max(l["p95"] for l in lat) if lat else None,
            "relay_latency_us_max": max(l["max"] for l in lat) if lat else None, "runs": len(ok)}


def plan(scn, quick):
    curl_n = 1 if quick else scn.curl_n
    chrome_n = 1 if quick else 3
    return [("curl", i) for i in range(1, curl_n + 1)], [("chrome", i) for i in range(1, chrome_n + 1)]


def run(args):
    started = time.time()
    out_dir = args.out_dir
    os.makedirs(out_dir, exist_ok=True)
    missing = missing_tools()
    if missing or os.geteuid() != 0:
        reason = f"missing tools: {', '.join(missing)}" if missing else "needs root (network namespaces, TUN devices)"
        return {"part": "lab", "status": "NOT RUN", "reason": reason, "runs": []}
    engine = choose_engine(getattr(args, "engine", "auto"))
    if engine == "netem" and not have_netem():
        return {"part": "lab", "status": "NOT RUN", "reason": "--engine netem requested but this kernel has no sch_netem", "runs": []}
    wanted = getattr(args, "scenarios", None)
    runs, base = [], {}
    for scn in SCENARIOS:
        if wanted and scn.id not in wanted:
            continue
        curls, chromes = plan(scn, args.quick)
        todo = curls + (chromes if not scn.chrome_skip else [])
        for client, rep in todo:
            rec = one_run(scn, client, rep, engine, base, out_dir, args.quick)
            runs.append(rec)
            print(f"[lab] {scn.id:13s} {client:6s} #{rep}  {rec['status']:8s} " + failing(rec), flush=True)
            if scn.id == "base" and client == "curl":
                base = base_overhead(runs)["phases_ms"]
        if scn.chrome_skip:
            for client, rep in chromes:
                runs.append({"scenario": scn.id, "client": client, "rep": rep, "engine": engine, "status": "NOT RUN",
                             "reason": f"Chrome not run: {scn.chrome_skip}", "checks": []})
    from .lab_report import annotate
    runs = annotate(runs)
    return {"part": "lab", "status": "DONE", "engine": engine, "quick": args.quick, "tools": oracles.tool_versions(),
            "tolerances": {"truth": "max(15 ms, 10%)", "tshark_same_packets_ms": lab_judge.SAME_PACKETS_MS,
                           "curl_har": "max(15 ms, 10%)"},
            "relay_overhead": base_overhead(runs), "seconds": round(time.time() - started), "runs": runs}


def failing(rec):
    if rec["status"] == "NOT RUN":
        return rec["reason"][:100]
    return "; ".join(f"{c['name']}: {c['detail']}" for c in rec["checks"] if not c["ok"])[:300]
