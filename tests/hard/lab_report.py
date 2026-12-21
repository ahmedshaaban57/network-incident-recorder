"""Root-cause notes for known failure patterns, and the Markdown tables of REPORT_LAB.md.

    python3 -m tests.hard.lab_report [results/lab.json [REPORT_LAB.md]]
"""
import json
import os
import statistics
from collections import Counter
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PHASES = ("dns", "tcp", "tls", "app", "transfer")

FAST_RETRANSMIT = ("Lab expectation, not a NIR bug: with a 1 MB response the segments behind the dropped one produce duplicate "
                   "ACKs/SACKs, so Linux retransmits within about one RTT (TShark: app+transfer of a few ms) instead of waiting for "
                   "the 200 ms RTO the plan assumed. No phase became slow, so NIR rightly blames none (and marks app ambiguous "
                   "because the client capture is missing a segment). The extra scenario dataloss-rto drops a segment with nothing behind it.")
SERVER_ONLY = ("NIR limitation (suspected): the retransmission is seen only in the server-side capture, where it comes after "
               "the response completed (frame after the last edge), so no phase range contains it and `_retrans_note` (frames after "
               "the request up to the first byte / response) stays silent. In the client capture the dropped original is never "
               "seen at all, so nobody can see the loss there; the 210 ms shows up as a plain slow app phase, correctly measured.")
CHROME_SPARE = ("Chrome behaviour, not a NIR bug: Chrome opens a second (backup/spare) connection ~250 ms after the first one "
                "stalls, so the request travels on the second connection and the injected SYN loss hit the unused one. NIR measures "
                "each connection correctly (HAR agrees: connect <1 ms); the ~250 ms Chrome waited is visible to neither NIR nor the HAR "
                "timings (it is 'blocked' time).")
CHROME_DNS = ("NIR limitation (suspected): the DNS lookup is joined to the FIRST connection to the host, which for Chrome is a spare "
              "connection that never carries the request; the connection that does carry it gets dns `unknown` (the HAR gives the "
              "lookup to the used connection). NIR is conservative, not wrong, but the lookup is attributed to the wrong request.")
KNOWN = {("dataloss", "rto_in_phase"): FAST_RETRANSMIT, ("dataloss", "blame"): FAST_RETRANSMIT,
         ("dataloss-rto", "retransmission_noted_server_capture"): SERVER_ONLY,
         ("synloss", "blame"): CHROME_SPARE, ("synloss", "truth_tcp"): CHROME_SPARE,
         ("synloss", "syn_retransmission_named"): CHROME_SPARE}


def root_cause(run, check):
    if run["client"] == "chrome" and check["name"] == "tshark_dns":
        return CHROME_DNS
    if run["scenario"] == "synloss" and run["client"] != "chrome":
        return None  # curl must pass this scenario; a failure there is not explained by Chrome's spare connection
    return KNOWN.get((run["scenario"], check["name"]))


def annotate(runs):
    for r in runs:
        if r["status"] != "FAIL":
            continue
        notes = [root_cause(r, c) or f"UNEXPLAINED: check {c['name']} failed ({c['detail'][:120]}); no root-cause analysis recorded"
                 for c in r["checks"] if not c["ok"]]
        r["root_cause_guess"] = " | ".join(dict.fromkeys(notes))
    return runs


# ------------------------------------------------------------------ Markdown
def med(vals):
    vals = [v for v in vals if v is not None]
    return f"{statistics.median(vals):.1f}" if vals else "-"


def phase_table(runs, scn):
    ok = [r for r in runs if r["status"] in ("PASS", "FAIL")]
    rows = ["| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |", "|---|---|---|---|---|---|---|---|---|"]
    for p in PHASES:
        nir = [(r["nir"]["chosen"]["phases"][p]["duration_ms"] if r["nir"]["chosen"] and r["nir"]["chosen"]["phases"][p]["status"] == "observed" else None) for r in ok]
        tsh = [r["tshark"].get(p) for r in ok]
        cur = [r.get("curl", {}).get(p) for r in ok if r["client"] == "curl"]
        har = [r.get("har", {}).get(p) for r in ok if r["client"] == "chrome"]
        dis = sum(1 for r in ok for d in r.get("disagreements", []) if d["phase"] == p)
        stat = Counter(r["nir"]["chosen"]["phases"][p]["status"] for r in ok if r["nir"]["chosen"])
        stat = ", ".join(f"{k} {v}" for k, v in sorted(stat.items()))
        inj = scn["inject"].get(p, "")
        truth = f"{inj + scn['base'].get(p, 0):.0f}" if inj != "" else ""
        rows.append(f"| {p} | {inj} | {truth} | {med(nir)} | {med(tsh)} | {med(cur)} | {med(har)} | {stat} | {dis} |")
    return "\n".join(rows)


def other_oracles(runs):
    ok = [r for r in runs if r.get("zeek") is not None]
    lines = []
    for r in ok:
        z, s = r["zeek"], r.get("suricata") or {}
        lines.append(f"| {r['client']} #{r['rep']} | {z['dns_rtt_ms']} | {z['tcp_history']} | {z['tcp_retransmit_letters']} | "
                     f"{s.get('retransmission_events', '-')} / {s.get('stream_anomalies', '-')} |")
        if r.get("zeek_server") is not None:
            zs, ss = r["zeek_server"], r.get("suricata_server") or {}
            lines.append(f"| {r['client']} #{r['rep']} (server-side capture) | {zs['dns_rtt_ms']} | {zs['tcp_history']} | "
                         f"{zs['tcp_retransmit_letters']} | {ss.get('retransmission_events', '-')} / {ss.get('stream_anomalies', '-')} |")
    head = ["| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |", "|---|---|---|---|---|"]
    return "\n".join(head + lines) if lines else "_Zeek/Suricata not run._"


def markdown(result, notes=""):
    from .lab_scenarios import SCENARIOS
    runs, out = result["runs"], []
    ro = result["relay_overhead"]
    out += ["# Lab report (part `lab`)", "",
            f"Engine: `{result['engine']}`  Quick: {result['quick']}  Wall time: {result['seconds']} s", "",
            "Tools: " + "; ".join(f"{k} {v}" for k, v in result["tools"].items()), "",
            f"Tolerances: {json.dumps(result['tolerances'])}", "",
            "## Relay overhead (scenario `base`)", "",
            f"Median relay latency per packet: {ro['relay_latency_us_median']} us (p95 of runs <= {ro['relay_latency_us_p95_max']} us, max {ro['relay_latency_us_max']} us) over {ro['runs']} runs. "
            "Phase durations of the undisturbed lab (TShark, medians, ms): " + ", ".join(f"{k} {v:.2f}" for k, v in ro["phases_ms"].items()) + ".", "",
            "## Totals", "", "| scenario | runs | pass | fail | not run |", "|---|---|---|---|---|"]
    for scn in SCENARIOS:
        rs = [r for r in runs if r["scenario"] == scn.id]
        c = {s: sum(r["status"] == s for r in rs) for s in ("PASS", "FAIL", "NOT RUN")}
        out.append(f"| {scn.id} | {len(rs)} | {c['PASS']} | {c['FAIL']} | {c['NOT RUN']} |")
    tot = {s: sum(r["status"] == s for r in runs) for s in ("PASS", "FAIL", "NOT RUN")}
    out += [f"| **all** | {len(runs)} | {tot['PASS']} | {tot['FAIL']} | {tot['NOT RUN']} |", ""]
    out += ["## Scenarios", ""]
    for scn in SCENARIOS:
        out += scenario_section(scn, runs, ro)
    out += ["## Failures", ""] + failure_list(runs) + ["", "## NOT RUN", ""] + not_run_list(runs)
    if notes:
        out += ["", notes]
    return "\n".join(out) + "\n"


def scenario_section(scn, runs, ro):
    rs = [r for r in runs if r["scenario"] == scn.id]
    out = [f"### {scn.id}: {scn.desc}", "", f"Expected blame: `{scn.expect_blame}`" + (f". {scn.note}" if scn.note else ""), ""]
    ran = [r for r in rs if r["status"] != "NOT RUN"]
    if ran:
        info = {"inject": scn.inject, "base": ro["phases_ms"]}
        out += [phase_table(rs, info), "", "Medians in ms over the runs that ran. NIR blamed: " +
                ", ".join(f"{r['client']}#{r['rep']}={r['nir']['chosen']['delay_phase'] if r['nir']['chosen'] else 'n/a'}" for r in ran), "",
                other_oracles(ran), ""]
    out += ["Runs: " + ", ".join(f"{r['client']}#{r['rep']} {r['status']}" for r in rs), ""]
    return out


def failure_list(runs):
    fails = [r for r in runs if r["status"] == "FAIL"]
    if not fails:
        return ["None."]
    out = []
    for r in fails:
        bad = "; ".join(f"`{c['name']}`: {c['detail']}" for c in r["checks"] if not c["ok"])
        out.append(f"* **{r['scenario']} / {r['client']} #{r['rep']}**: {bad}\n  * root cause guess: {r.get('root_cause_guess')}")
    return out


def not_run_list(runs):
    seen = {}
    for r in runs:
        if r["status"] == "NOT RUN":
            seen.setdefault((r["scenario"], r["client"], r["reason"]), 0)
            seen[(r["scenario"], r["client"], r["reason"])] += 1
    return [f"* {s} / {c} x{n}: {why}" for (s, c, why), n in seen.items()] or ["None."]


def main(argv):
    src = argv[0] if argv else os.path.join(HERE, "results", "lab.json")
    dst = argv[1] if len(argv) > 1 else os.path.join(HERE, "REPORT_LAB.md")
    notes_path = os.path.join(HERE, "lab_notes.md")
    notes = open(notes_path).read() if os.path.exists(notes_path) else ""
    open(dst, "w").write(markdown(json.load(open(src)), notes))
    print("wrote", dst)


if __name__ == "__main__":
    main(sys.argv[1:])
