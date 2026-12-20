"""Render REPORT_DATA.md from the data.json structure. Root-cause notes are curated in ROOT_CAUSES."""
from __future__ import annotations

import collections
import re

# (regex over "group | id | detail | site", root-cause guess). First match wins. Written by a human after reading results.
ROOT_CAUSES = []
try:
    from .data_notes import ROOT_CAUSES  # noqa: F811
except ImportError:
    pass


def _cause(c):
    key = " | ".join(str(c.get(k, "")) for k in ("group", "id", "detail", "site"))
    for pat, text in ROOT_CAUSES:
        if re.search(pat, key):
            return text
    return "not yet analysed"


def _cluster(c):
    reason = re.sub(r"/[^\s:]+", "<path>", c.get("detail", ""))
    reason = re.sub(r"\d+", "N", reason)[:110]
    return (c.get("kind") or c["group"], c.get("site") or "", reason)


def write_report(res, path):
    L = []
    a = L.append
    a("# Hard tests, part data: results\n")
    a(f"Run: {res['date']} ({'--quick, reduced' if res['quick'] else 'full heavy run'}), {res['seconds']} s wall. "
      f"Machine: {res['machine']['platform']}, {res['machine']['cpus']} CPUs.\n")
    a("Tools: " + "; ".join(f"{k} {v}" for k, v in res["tools"].items()) + "\n")
    a("Raw results with every case: `tests/hard/results/data.json` (git-ignored; the numbers below are copied from it). "
      "Re-run: `python3 -m tests.hard.data_main` (add `--quick` for 20 fuzz iterations and a scaled-down big file).\n")
    a("## Results\n")
    a("| group | cases | pass | fail | not run |\n|---|---:|---:|---:|---:|")
    tot = collections.Counter()
    for g, s in res["summary"].items():
        a(f"| {g} | {s['cases']} | {s['pass']} | {s['fail']} | {s['not_run']} |")
        tot.update(s)
    a(f"| **total** | {tot['cases']} | {tot['pass']} | {tot['fail']} | {tot['not_run']} |\n")
    a("PASS/FAIL rules, FAIL = a NIR crash/traceback, a wrong number, a guess where `unknown` was required, or a number that differs "
      "from TShark's own field for the same frames. Nothing was tuned after seeing results; where a test itself was wrong, the fix is "
      "described under *Test bugs found and fixed while building*.\n")
    cases = res["cases"]
    # ---- NOT RUN
    nr = [c for c in cases if c["status"] == "NOT RUN"]
    a("## NOT RUN (with reasons)\n")
    if not nr:
        a("None.\n")
    else:
        cnt = collections.Counter((c["group"], c["detail"]) for c in nr)
        for (g, d), n in sorted(cnt.items()):
            ex = next(c["id"] for c in nr if c["group"] == g and c["detail"] == d)
            a(f"- [{g}] {n}x, e.g. `{ex}`: {d}")
        a("")
    # ---- FAIL
    a("## FAIL with root-cause guesses\n")
    fails = [c for c in cases if c["status"] == "FAIL"]
    if not fails:
        a("None.\n")
    fz = [c for c in fails if c["group"] == "fuzz"]
    other = [c for c in fails if c["group"] != "fuzz"]
    if other:
        a("### Non-fuzz\n")
        for c in other:
            a(f"- **[{c['group']}] {c['id']}**: {c['detail'][:400]}" + (f" (at `{c['site']}`)" if c.get("site") else "")
              + f"\n  - root cause guess: {_cause(c)}")
        a("")
    if fz:
        a("### Fuzzing (clustered by importer, failing line and message; one cluster can hold many iterations)\n")
        cl = collections.OrderedDict()
        for c in fz:
            cl.setdefault(_cluster(c), []).append(c)
        a("| importer | failing site | message | iterations | first examples (mutation) |\n|---|---|---|---:|---|")
        for (kind, site, reason), items in sorted(cl.items(), key=lambda kv: (kv[0][0], -len(kv[1]))):
            ex = ", ".join(f"#{i['id'].split('#')[-1]} {i.get('mutation')}" for i in items[:3])
            a(f"| {kind} | `{site}` | {reason} | {len(items)} | {ex} |")
        a("")
        a("Root-cause guesses for the clusters:\n")
        seen = set()
        for (kind, site, reason), items in sorted(cl.items(), key=lambda kv: (kv[0][0], -len(kv[1]))):
            t = _cause(items[0])
            if (kind, site, t) in seen:
                continue
            seen.add((kind, site, t))
            a(f"- {kind} `{site}`: {t}")
        a("")
        if res.get("fuzz_failure_inputs"):
            a(f"Failing inputs were saved in `{res['fuzz_failure_inputs']}` (git-ignored) for reproduction; each case is reproducible from "
              "seed + importer + iteration number (see `data.json`).\n")
    # ---- big file
    bf = res.get("big_file")
    if bf:
        a("## Very large capture\n")
        a(f"File: {bf['file_bytes'] / 2**20:.0f} MiB ({'meets' if bf['requirement_met'] else 'DOES NOT meet'} the 300 MB requirement), "
          f"built in {bf['build_seconds']} s from {2 ** bf['doublings']} time-shifted copies of `fixtures/lab-capture/capture.pcap` "
          f"(editcap -t + mergecap, {bf['doublings']} doublings). Limits: {bf['limits']['seconds']} s per stage, "
          f"{bf['limits']['rss_bytes'] / 2**30:.0f} GiB peak RSS (ru_maxrss of the process tree), child capped at "
          f"{bf['limits']['address_space_cap_bytes'] / 2**30:.0f} GiB address space.\n")
        if bf.get("note"):
            a(f"**{bf['note']}**\n")
        a("| stage | exit | wall seconds | peak RSS | note |\n|---|---:|---:|---:|---|")
        for n, s in bf["stages"].items():
            rss = "n/a" if s["peak_rss_bytes"] is None else f"{s['peak_rss_bytes'] / 2**30:.2f} GiB"
            note = "killed at the time limit" if s["timed_out"] else (s["stderr_tail"].strip().splitlines() or [""])[-1][:100]
            a(f"| {n} | {s['exit']} | {s['seconds']} | {rss} | {note} |")
        a("")
        if bf.get("scaling"):
            a("Scaling of `convert pcap` (same traffic, doubled copies): " + "; ".join(
                f"{x['mib']:.1f} MiB / {x['packets']} packets: {x['seconds']} s, {x['rss_gib']:.2f} GiB" for x in bf["scaling"]) + "\n")
    # ---- details of passes worth knowing
    a("## What each group checks\n")
    a("- **cli-edge**: missing files, bad option values; PASS = clean one-line message or exit 0, FAIL = traceback / hang / silent non-zero.")
    a("- **honesty-events**: every event of `fixtures/lab-capture` (+ its curl files), `evidence/lab-tls`, `evidence/compare`, "
      "`fixtures/incident-2026-12-10` removed one at a time; the phase must stop being a number unless another source measured it, "
      "no other phase may change its number, the finding must not blame it, a hint must exist.")
    a("- **honesty-packets**: `editcap` deletes the SYN-ACK, DNS answer, first response byte or ServerHello frame of each request; same rules.")
    a("- **public**: pinned public captures (`captures.json`): converts, every start/end event cites a frame whose timestamp matches TShark, "
      "tcp = SYN to SYN-ACK frames, app + transfer = `http.time`, dns = `dns.time`, QUIC and IPv6 expectations. "
      "**public-out-of-order**: packets shuffled inside windows; **public-truncated**: cut at 10 byte offsets; "
      "**public-ipv6-synthetic**: a generated IPv6 DNS/TCP/HTTP capture with known gaps.")
    a("- **fuzz**: own seeded mutator through the CLI (`convert <kind>`, `import`, `add`), see `data_fuzz.py`. PASS = exit 0, or non-zero with a message and no traceback.")
    a("- **big-file**: see above.\n")
    a("## Honest limitations\n")
    a("- The public captures are small protocol samples (Wireshark/Zeek test suites), mostly without DNS joined to HTTP; browser-scale captures were not reachable (GitHub raw only).")
    a("- No public capture combines DNS-over-IPv6 with TCP-over-IPv6; that combination is covered only by a generated capture (ground truth by construction).")
    a("- `http.time` is compared as app + transfer (request to last response frame); where TShark prints none the request is not compared (counted in the detail).")
    a("- Fuzz seeds come from repo fixtures; only classic libpcap files are mutated structurally (byte level), pcapng only through generic byte mutations (not in the seed set).")
    a("- Peak memory is the maximum over the process tree (wait4 `ru_maxrss`), not the sum of NIR and TShark.")
    a("- Light run (`tests/test_hard_light.py`) uses 20 fuzz iterations and the repo fixtures only; the numbers here come from the heavy run.\n")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))
