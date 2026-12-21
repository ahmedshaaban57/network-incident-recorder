"""Exit 1 if the heavy hard tests have a failure that is not a documented, root-caused one.

Every entry below is explained in docs/HARD_TESTS_REPORT.md. None of them is hidden: the runs still
count them as FAIL in every report; this check only keeps the weekly CI job red for NEW failures.
Usage: python3 -m tests.hard.check_known RESULTS_DIR   (the folder with lab.json and/or data.json)
"""
import json
import os
import sys

# lab: (scenario, client) -> report id
KNOWN_LAB = {
    ("synloss", "chrome"): "L3 Chrome backup connection after a lost SYN (client behaviour, invisible to NIR and to the HAR)",
    ("dataloss", "curl"): "L4 lab expectation: fast retransmit, not a 200 ms RTO, so no phase is slow",
}
# data: (group, id prefix) -> report id
KNOWN_DATA = {
    ("public-truncated", ""): "T1 design limit: a request cut before it was sent drops its connection's DNS/TCP numbers",
    ("public-out-of-order", "zeek-http_bro.org"): "O2 limit: packets with the same timestamp cannot be put back in order; NIR says ambiguous",
    ("big-file", ""): "B1 partly fixed: the 427 MB capture still needs more than 10 minutes / 4 GiB",
}


def unexpected(results_dir: str) -> list[str]:
    bad = []
    lab = os.path.join(results_dir, "lab.json")
    if os.path.exists(lab):
        with open(lab, encoding="utf-8") as fh:
            for r in json.load(fh)["runs"]:
                if r["status"] == "FAIL" and (r["scenario"], r["client"]) not in KNOWN_LAB:
                    why = r.get("reason") or "; ".join(f"{c['name']}: {c.get('detail', '')}"
                                                       for c in r.get("checks", []) if not c.get("ok"))
                    bad.append(f"lab {r['scenario']} {r['client']} #{r['rep']}: {why}")
    data = os.path.join(results_dir, "data.json")
    if os.path.exists(data):
        with open(data, encoding="utf-8") as fh:
            for c in json.load(fh)["cases"]:
                if c["status"] == "FAIL" and not any(c["group"] == g and str(c["id"]).startswith(p)
                                                     for g, p in KNOWN_DATA):
                    bad.append(f"data {c['group']} {c['id']}: {c['detail']}")
    if not os.path.exists(lab) and not os.path.exists(data):
        bad.append(f"no lab.json or data.json in {results_dir}: the runs did not finish")
    return bad


def main() -> int:
    bad = unexpected(sys.argv[1] if len(sys.argv) > 1 else "tests/hard/results")
    for line in bad:
        print("NEW FAILURE:", line)
    print(f"{len(bad)} failure(s) not documented in docs/HARD_TESTS_REPORT.md")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
