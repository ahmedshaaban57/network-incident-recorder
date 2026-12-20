#!/usr/bin/env python3
"""Build examples/upstream-comparison.md from the recorded upstream comparison run.

Inputs (all recorded, nothing simulated): evidence/compare/ (k6 --out json, blackbox_exporter
probe outputs, curl --write-out JSON, compare.pcap), the REA transcript of the run
(docs/evidence/rea-7.1.0/09-*.json) and REA's TShark view of the capture (10-*.json).
Our app's numbers come from importing the same files with nir.
"""
import json
import re
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
from helpers import rea_packets  # noqa: E402
from nir import importer, store  # noqa: E402
from nir.adapters import blackbox, curl, k6, pcap  # noqa: E402
from nir.adapters.common import write_jsonl  # noqa: E402
from nir.timeline import PHASE_LABEL, analyse  # noqa: E402

CMP = os.path.join(ROOT, "evidence", "compare")


def build_db(tmp):
    conn = store.connect(os.path.join(tmp, "cmp.db"))
    batches = [("pcap", pcap.convert(os.path.join(CMP, "compare.pcap"), "cmp", "lab-web")[0]),
               ("k6", k6.convert(os.path.join(CMP, "k6-out.json"), "cmp", "lab-web")[0])]
    for f in sorted(os.listdir(CMP)):
        p = os.path.join(CMP, f)
        if f.startswith("bbe-") and f.endswith(".prom"):
            batches.append((f, blackbox.convert(p, "cmp", "lab-web")[0]))
        if f.startswith("curl-") and f.endswith(".json") and not f.endswith(".meta.json"):
            batches.append((f, curl.convert(p, "cmp", "lab-web")[0]))
    for name, evs in batches:
        path = os.path.join(tmp, name + ".jsonl")
        with open(path, "w") as fh:
            write_jsonl(evs, fh)
        importer.import_file(conn, path)
    return conn


def tshark_dns_time(host):
    """TShark's dns.time for the answered A query of `host` (what a dns.time-based view shows)."""
    pk = rea_packets("10-inspect_packet_capture-compare-dns.json")
    for p in pk:
        if p.get("dns.qry.name") == host and p.get("dns.qry.type") == "1" and p.get("dns.time"):
            return float(p["dns.time"]) * 1000, p.get("frame.number")
    return None, None


def main(out_path):
    tmp = tempfile.mkdtemp()
    conn = build_db(tmp)
    a = analyse(conn, "cmp", "lab-web")
    req = {t.request_id: t for t in a.requests}
    k6pts = {}
    for line in open(os.path.join(CMP, "k6-out.json")):
        r = json.loads(line)
        if r.get("type") == "Point" and r["metric"].startswith("http_req_"):
            k6pts.setdefault(r["data"]["tags"].get("request_id"), {})[r["metric"]] = r["data"]["value"]
    k6con = {json.loads(l)["request_id"]: json.loads(l)["timings"]
             for l in open(os.path.join(CMP, "k6-timings.jsonl"))}

    def bbe(id_):
        d = {}
        for line in open(os.path.join(CMP, f"{id_}.prom")):
            if line.startswith('probe_http_duration_seconds{phase="'):
                k = line.split('"')[1]
                d[k] = float(line.split()[-1]) * 1000
        return d

    def curlw(id_, idx=0):
        f = id_ if id_.endswith(".json") else f"{id_}.json"
        return [json.loads(l) for l in open(os.path.join(CMP, f)) if l.strip()][idx]

    def pcap_req(host):
        for t in a.requests:
            if any(e.host == host and e.observer.startswith("pcap") for e in t.events):
                return t
        return None

    def ms(x):
        return "-" if x is None else f"{x:.1f} ms"

    rows = []
    # Scenario 1: slow DNS (lab DNS delays the answer by 800 ms)
    c = curlw("curl-001")
    b = bbe("bbe-001")
    k = k6pts["k6-001"]
    ts, fr = tshark_dns_time("slow-dns-k6.lab.test")
    t_k6 = req["k6-001"]
    rows.append(("Slow DNS (800 ms)",
                 f"time_namelookup {c['time_namelookup'] * 1000:.1f} ms",
                 f"looking_up {k6con['k6-001']['looking_up']}; blocked {k['http_req_blocked']:.1f} ms; "
                 f"http_req_duration {k['http_req_duration']:.1f} ms",
                 f"resolve {b['resolve']:.1f} ms",
                 f"dns.time {ms(ts)} (frame {fr})",
                 f"k6-001: DNS {ms(t_k6.phases['dns'].duration_ms)} (pcap) inside k6 blocked "
                 f"{ms(t_k6.composites['dns+wait'].duration_ms)}; delay starts in {t_k6.delay_phase}"))
    # Scenario 2: slow app
    c = curlw("curl-002")
    b = bbe("bbe-002")
    k = k6pts["k6-002"]
    t_k6 = req["k6-002"]
    rows.append(("Slow application (1500 ms)",
                 f"starttransfer-pretransfer {(c['time_starttransfer'] - c['time_pretransfer']) * 1000:.1f} ms",
                 f"waiting {k['http_req_waiting']:.1f} ms",
                 f"processing {b['processing']:.1f} ms", "n/a",
                 f"k6-002: app {ms(t_k6.phases['app'].duration_ms)}; delay starts in {t_k6.delay_phase}"))
    # Scenario 3: first DNS query lost (resolver retries after 1 s)
    c = curlw("curl-003")
    b = bbe("bbe-003")
    k = k6pts["k6-003"]
    ts_k6, fr_k6 = tshark_dns_time("drop-first-k6.lab.test")
    ts_bb, fr_bb = tshark_dns_time("drop-first-bbe.lab.test")
    ts_cu, fr_cu = tshark_dns_time("drop-first-curl.lab.test")
    t_k6 = req["k6-003"]
    t_bb = pcap_req("drop-first-bbe.lab.test")
    rows.append(("Lost first DNS query (1 s retry)",
                 f"time_namelookup {c['time_namelookup'] * 1000:.1f} ms",
                 f"looking_up {k6con['k6-003']['looking_up']}; blocked {k['http_req_blocked']:.1f} ms; "
                 f"http_req_duration {k['http_req_duration']:.1f} ms",
                 f"resolve {b['resolve']:.1f} ms",
                 f"dns.time: curl's retry {ms(ts_cu)} (same id, flagged retransmission); "
                 f"k6's {ms(ts_k6)}, blackbox's {ms(ts_bb)} (new id, NOT flagged)",
                 f"pcap lookup: k6-003 {ms(t_k6.phases['dns'].duration_ms)}, blackbox "
                 f"{ms(t_bb.phases['dns'].duration_ms) if t_bb else '-'}, curl-003 "
                 f"{ms(req['curl-003'].phases['dns'].duration_ms)}"))
    # Scenario 4: reused connection, response body stalls ~40 ms
    c = curlw("curl-004-005.json", 1)
    k = k6pts["k6-005"]
    t_cu, t_k6 = req["curl-005"], req["k6-005"]
    rows.append(("Reused connection; body stalls ~40 ms",
                 f"num_connects 0; time_connect {c['time_connect']}; total-starttransfer "
                 f"{(c['time_total'] - c['time_starttransfer']) * 1000:.1f} ms",
                 f"connecting {k['http_req_connecting']}; receiving {k['http_req_receiving']:.1f} ms",
                 "n/a (new connection per probe)", "n/a",
                 f"curl-005 tcp {t_cu.phases['tcp'].status}, transfer {ms(t_cu.phases['transfer'].duration_ms)}; "
                 f"k6-005 tcp {t_k6.phases['tcp'].status}, transfer {ms(t_k6.phases['transfer'].duration_ms)}"))

    lines = ["# Same scenario: pinned upstream tools vs nir", "",
             "Generated by `tools/compare_upstream.py` from the recorded run in `evidence/compare/`. "
             "That run was recorded under REA `capture_process_scenario` (transcript "
             "`docs/evidence/rea-7.1.0/09-*.json`), and REA's TShark view of the capture is in `10-*.json`. "
             "Every tool hit the same lab DNS and HTTP servers inside one private network namespace, "
             "each with its own host names. Tools: curl 8.5.0, k6 v2.4.0, blackbox_exporter 0.30.0 and "
             "TShark 4.2.2, plus nir combining the pcap with each tool's own output.", "",
             "| scenario | curl 8.5.0 | k6 v2.4.0 | blackbox_exporter 0.30.0 | TShark 4.2.2 `dns.time` | nir (pcap + tool output) |",
             "|---|---|---|---|---|---|"]
    for r in rows:
        lines.append("| " + " | ".join(x.replace("|", "\\|") for x in r) + " |")
    lines += ["", "## Reading the table", "",
              "* **Where upstream is better:** curl and blackbox_exporter measure DNS correctly on "
              "their own, including the lost first query, without a capture. blackbox_exporter also "
              "probes continuously and alerts, and k6 generates load. nir does neither: it explains "
              "evidence after the fact.",
              "* **k6 shortcoming (verified):** k6 never fills `looking_up` (it is 0 even for an 800 ms lookup). "
              "The DNS time appears only in `http_req_blocked`, which the docs describe as waiting "
              "for a connection slot, and `http_req_duration` excludes it. A k6 user sees about 2 ms "
              "for a request that took about 805 ms. nir reports k6's blocked time as `dns+wait` "
              "(\"DNS resolution or waiting for a connection\"). With a pcap it attributes the time "
              "to DNS and checks that the two agree.",
              "* **TShark shortcoming (verified):** `dns.time` times each DNS transaction on its own. "
              "Go resolvers (k6, blackbox_exporter) retry a lost query with a new transaction id, which "
              "TShark does not flag as a retransmission. A `dns.time`-based view therefore shows "
              "under 1 ms for a lookup that took about 1 s. nir chains an unanswered query with its "
              "retry and measures from the first attempt. Its result agrees with the tools' own clocks "
              "(k6 blocked, blackbox resolve).",
              "* **Reused connections:** curl reports `time_connect=0` and k6 `connecting=0`. Both look "
              "like a 0 ms connect. nir shows them as `skipped`, and all three sources agree on the "
              "~40 ms body stall in `transfer`.",
              "* **Limit:** blackbox_exporter sends no request id, so its probes and the matching pcap "
              "requests (`compare.pcap:tcpN#1`) are listed side by side, not joined. Both show the "
              "same delay.",
              "", "## nir findings for every request in the run", "",
              "`converted/X.jsonl:N` is line N of the file nir's converter produced from "
              "`evidence/compare/X` (re-create with `nir convert`).", ""]
    for t in a.requests:
        finding = re.sub(r"\[[^\]]*?" + re.escape(os.path.basename(tmp)) + r"/", "[converted/", t.finding)
        lines.append(f"- **{t.request_id}**: {finding}")
    with open(out_path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "examples", "upstream-comparison.md"))
