"""Heavy hard-test runner:  sudo python3 -m tests.hard.run --part lab|data|all [--quick] [--engine auto|tun|netem]

Writes tests/hard/results/<part>.json and merges the part into tests/hard/results/summary.json.
Part `data` lives in tests/hard/data_main.py (run(args) -> result dict); if it is not there the part is
recorded as NOT RUN, with the reason.
"""
import argparse
import importlib
import json
import os
import platform
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")
STATUSES = ("PASS", "FAIL", "NOT RUN")


def run_part(name, args):
    module = {"lab": "tests.hard.lab_main", "data": "tests.hard.data_main"}[name]
    try:
        mod = importlib.import_module(module)
    except ModuleNotFoundError as e:
        if e.name != module:
            raise
        return {"part": name, "status": "NOT RUN", "reason": "not built", "runs": []}
    return mod.run(args)


def counts(runs):
    return {s.lower().replace(" ", "_"): sum(1 for r in runs if r.get("status") == s) for s in STATUSES} | {"total": len(runs)}


def per_scenario(runs):
    out = {}
    for r in runs:
        key = r.get("scenario") or r.get("case") or "?"
        out.setdefault(key, []).append(r)
    return {k: counts(v) for k, v in out.items()}


def summarise(result):
    runs = result.get("runs", [])
    return {"status": result.get("status"), "reason": result.get("reason"), "engine": result.get("engine"),
            "quick": result.get("quick"), "seconds": result.get("seconds"), "counts": counts(runs),
            "scenarios": per_scenario(runs), "relay_overhead": result.get("relay_overhead"),
            "tools": result.get("tools")}


def merge_summary(out_dir, name, result):
    path = os.path.join(out_dir, "summary.json")
    summary = json.load(open(path)) if os.path.exists(path) else {"parts": {}}
    summary["parts"][name] = summarise(result)
    summary["updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    summary["machine"] = {"platform": platform.platform(), "python": platform.python_version()}
    json.dump(summary, open(path, "w"), indent=1)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--part", choices=["lab", "data", "all"], default="all")
    ap.add_argument("--quick", action="store_true", help="1 repetition per client / small iteration counts")
    ap.add_argument("--engine", choices=["auto", "tun", "netem"], default="auto")
    ap.add_argument("--scenarios", type=lambda s: s.split(","), help="lab only: comma-separated scenario ids")
    ap.add_argument("--out-dir", default=RESULTS)
    args = ap.parse_args(argv)
    os.makedirs(args.out_dir, exist_ok=True)
    failed = False
    for name in (["lab", "data"] if args.part == "all" else [args.part]):
        result = run_part(name, args)
        json.dump(result, open(os.path.join(args.out_dir, f"{name}.json"), "w"), indent=1)
        merge_summary(args.out_dir, name, result)
        c = counts(result.get("runs", []))
        print(f"== {name}: {result.get('status')} {c}" + (f" ({result['reason']})" if result.get("reason") else ""), flush=True)
        failed |= c["fail"] > 0
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
