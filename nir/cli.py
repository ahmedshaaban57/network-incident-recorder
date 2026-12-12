"""Command line interface: `python -m nir --db FILE {import,timeline,report} ...`"""
from __future__ import annotations

import argparse
import sys

from . import importer, report, store
from .schema import PHASES
from .timeline import analyse


def _thresholds(values):
    out = {}
    for v in values or []:
        phase, _, ms = v.partition("=")
        if phase not in PHASES or not ms:
            raise argparse.ArgumentTypeError(f"bad --threshold {v!r}, expected e.g. dns=100")
        out[phase] = float(ms)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="nir", description="Offline network incident recorder")
    ap.add_argument("--db", default="incidents.db", help="SQLite database path")
    sub = ap.add_subparsers(dest="cmd", required=True)

    imp = sub.add_parser("import", help="import JSON-Lines event/claim files")
    imp.add_argument("files", nargs="+")

    for name in ("timeline", "report"):
        p = sub.add_parser(name, help=f"{name} for a branch/service/time window")
        p.add_argument("--branch", required=True, help="network branch (site/location)")
        p.add_argument("--service", required=True)
        p.add_argument("--since", help="ISO-8601 with timezone, inclusive")
        p.add_argument("--until", help="ISO-8601 with timezone, inclusive")
        p.add_argument("--threshold", action="append", metavar="PHASE=MS",
                       help="override a slow threshold, e.g. app=500 (repeatable)")
        p.add_argument("--proximity", type=float, default=60.0,
                       help="seconds around a request to list unjoined events as candidates")
        if name == "timeline":
            p.add_argument("--format", choices=("text", "json"), default="text")
        else:
            p.add_argument("--out", help="write Markdown here instead of stdout")
            p.add_argument("--title", default="Incident report")

    args = ap.parse_args(argv)
    conn = store.connect(args.db)

    if args.cmd == "import":
        rc = 0
        for f in args.files:
            res = importer.import_file(conn, f)
            print(res.summary())
            for m in res.reject_messages:
                print("  rejected " + m)
            rc |= int(res.rejects > 0)
        return rc

    a = analyse(conn, args.branch, args.service, args.since, args.until,
                _thresholds(args.threshold), args.proximity)
    if args.cmd == "timeline":
        sys.stdout.write(report.render_json(a) if args.format == "json" else report.render_text(a))
    else:
        md = report.render_markdown(a, args.title)
        if args.out:
            with open(args.out, "w") as fh:
                fh.write(md)
            print(f"wrote {args.out}")
        else:
            sys.stdout.write(md)
    return 0
