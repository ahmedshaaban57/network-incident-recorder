"""Command line interface: `python -m nir --db FILE {import,timeline,report} ...`"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from contextlib import closing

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


def _utf8_stdio() -> None:
    """Write UTF-8 whatever the locale or Windows code page (claims may be Arabic).

    surrogateescape passes through argv bytes that a non-UTF-8 locale could not decode.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="surrogateescape")
        except (AttributeError, ValueError):
            pass


def main(argv=None) -> int:
    """Run one command. Bad input ends in a one-line message and exit status 2, never a traceback
    (set NIR_DEBUG=1 to see the traceback). Found by the phase 3 fuzzer and CLI edge tests."""
    try:
        return _main(argv)
    except KeyboardInterrupt:
        print("nir: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - every failure gets a plain message
        if os.environ.get("NIR_DEBUG"):
            raise
        print(f"nir: {_plain_error(exc)}", file=sys.stderr)
        return 2


def _plain_error(exc: BaseException) -> str:
    """One line a beginner can act on, naming the problem and never a Python stack."""
    import json
    if isinstance(exc, FileNotFoundError):
        return f"file not found: {exc.filename}"
    if isinstance(exc, IsADirectoryError):
        return f"expected a file but got a folder: {exc.filename}"
    if isinstance(exc, PermissionError):
        return f"permission denied: {exc.filename}"
    if isinstance(exc, OSError):
        return f"cannot read or write {exc.filename or 'a file'}: {exc.strerror or exc}"
    if isinstance(exc, UnicodeDecodeError):
        return "the input is not UTF-8 text (is it the right file, or a binary file?)"
    if isinstance(exc, RecursionError):
        return "the input is nested too deeply to be a real export; refusing to read it"
    if isinstance(exc, json.JSONDecodeError):
        return f"the input is not valid JSON ({exc.msg} at line {exc.lineno}, column {exc.colno})"
    if isinstance(exc, sqlite3.Error):
        return f"database problem: {exc}"
    known = ("SchemaError", "PcapError", "OtelError", "ZeekError", "SysmonError", "IngestError")
    if type(exc).__name__ in known or isinstance(exc, ValueError) and str(exc):
        return str(exc).strip().splitlines()[0][:500] if str(exc).strip() else type(exc).__name__
    # TypeError, AttributeError, KeyError, decimal errors...: a field had the wrong type or was missing
    return (f"the input does not have the expected format ({type(exc).__name__}: "
            f"{str(exc).splitlines()[0][:200] if str(exc) else 'no details'})")


def _main(argv=None) -> int:
    _utf8_stdio()
    ap = argparse.ArgumentParser(prog="nir", description="Offline network incident recorder")
    ap.add_argument("--db", default=os.environ.get("NIR_DB") or "incidents.db",
                    help="SQLite database path (default: $NIR_DB, else incidents.db)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    imp = sub.add_parser("import", help="import JSON-Lines event/claim files")
    imp.add_argument("files", nargs="+")

    conv = sub.add_parser("convert", help="convert upstream output (pcap, curl, har, k6, blackbox, zeek, otel, sysmon) to schema-v1 JSONL")
    conv.add_argument("kind", choices=("pcap", "curl", "har", "k6", "blackbox", "zeek", "otel", "sysmon"))
    conv.add_argument("file", help="input file (zeek: directory holding conn/dns/http logs)")
    conv.add_argument("--branch", required=True)
    conv.add_argument("--service", required=True)
    conv.add_argument("--out", help="output .jsonl (default: stdout)")
    conv.add_argument("--started-at", help="curl only: epoch seconds or ISO time the run started")
    conv.add_argument("--request-id", action="append", help="curl only: request id per transfer")
    conv.add_argument("--tls-keylog", help="pcap only: SSLKEYLOGFILE written by the client, to read HTTPS")

    add = sub.add_parser("add", help="detect, convert and import evidence files in one step "
                                     "(pcap, HAR, curl, k6, blackbox, Zeek logs, OTLP JSON, Sysmon, nir JSONL, .zip)")
    add.add_argument("files", nargs="+")
    add.add_argument("--branch", required=True, help="network branch (site/location)")
    add.add_argument("--service", required=True)
    add.add_argument("--started-at", help="curl/blackbox only: when the run started (epoch or ISO with zone)")

    for name, hlp in (("serve", "local web viewer for timelines"),
                      ("dashboard", "same as serve, and opens the browser on the right address")):
        srv = sub.add_parser(name, help=hlp)
        srv.add_argument("--host", default="127.0.0.1")
        srv.add_argument("--port", type=int, default=8765,
                         help="first port to try; if another program uses it, the next free one is used")
        srv.add_argument("--max-upload-mb", type=int, default=2048, help="largest upload accepted by the viewer")
        srv.add_argument("--open", action="store_true", default=(name == "dashboard"),
                         help="open the dashboard in the default browser")

    sub.add_parser("data", help="list the saved incidents and how much space they take")
    dele = sub.add_parser("delete", help="delete one saved incident and the copies of its files, for good")
    dele.add_argument("--branch")
    dele.add_argument("--service")
    dele.add_argument("--leftovers", action="store_true", help="delete the copies that no incident uses instead")
    dele.add_argument("--yes", action="store_true", help="really delete; without it, only say what would go")

    for name in ("timeline", "report", "summary"):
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
        elif name == "report":
            p.add_argument("--out", help="write Markdown here instead of stdout")
            p.add_argument("--title", default="Incident report")

    args = ap.parse_args(argv)
    if args.cmd == "convert":
        return _convert(args)
    if args.cmd in ("serve", "dashboard"):
        from .web import serve
        folder = os.path.dirname(os.path.abspath(args.db))
        if not os.path.isdir(folder):
            print(f"nir: the folder {folder} does not exist, so {os.path.basename(args.db)} cannot be kept there", file=sys.stderr)
            return 2
        try:
            serve(args.db, args.host, args.port, args.max_upload_mb, open_browser=args.open)
        except OSError as exc:
            print(f"nir: cannot start the dashboard: {exc}", file=sys.stderr)
            return 1
        return 0
    # Windows cannot delete or move a database file that is still open, so always close it.
    with closing(store.connect(args.db)) as conn:
        return _run(args, conn)


def _run(args, conn) -> int:
    if args.cmd == "add":
        from . import ingest
        missing = [f for f in args.files if not os.path.exists(f)]
        if missing:
            print("not found: " + ", ".join(missing), file=sys.stderr)
            return 2
        files = []
        for f in args.files:
            if os.path.isdir(f):  # e.g. a folder of Zeek logs
                files += [(n, os.path.join(f, n)) for n in sorted(os.listdir(f))
                          if os.path.isfile(os.path.join(f, n))]
            else:
                files.append((os.path.basename(f), f))
        items = ingest.add_files(conn, args.db, files, args.branch, args.service, args.started_at)
        for it in items:
            print(it.line())
            for m in it.reject_messages:
                print("  rejected " + m)
        print(f"copies and converted files kept in {os.path.dirname(items[0].jsonl) if items and items[0].jsonl else os.path.abspath(args.db) + '.evidence'}")
        return int(any(it.error or it.rejects for it in items))
    if args.cmd in ("data", "delete"):
        return _saved(args, conn)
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
                _thresholds(args.threshold), args.proximity,
                keep_raw=getattr(args, "format", "") == "json")
    if args.cmd == "summary":
        sys.stdout.write(report.render_summary(a))
    elif args.cmd == "timeline":
        sys.stdout.write(report.render_json(a) if args.format == "json" else report.render_text(a))
    else:
        md = report.render_markdown(a, args.title)
        if args.out:
            with open(args.out, "w", encoding="utf-8", errors="surrogateescape") as fh:
                fh.write(md)
            print(f"wrote {args.out}")
        else:
            sys.stdout.write(md)
    return 0


def _saved(args, conn) -> int:
    from . import saved
    rows = saved.incidents(conn, args.db)
    folders, extra = saved.leftovers(conn, args.db)
    if args.cmd == "data":
        for r in rows:
            print(f"{r.branch} / {r.service}: {r.events:,} events from {r.first} to {r.last}, {saved.human(r.bytes)} of copied files")
        print(f"database {os.path.abspath(args.db)}: {saved.human(saved.database_bytes(args.db))}")
        if folders:
            print(f"copies that no incident uses: {len(folders)} folder(s), {saved.human(extra)} (nir delete --leftovers)")
        return 0
    left = []
    if args.leftovers:
        print(f"copies that no incident uses: {len(folders)} folder(s), {saved.human(extra)}")
        if args.yes:
            left = saved.delete_leftovers(conn, args.db)[1]
    else:
        r = next((r for r in rows if (r.branch, r.service) == (args.branch, args.service)), None)
        if r is None:
            print("no such incident; `nir data` lists the saved ones (give both --branch and --service)", file=sys.stderr)
            return 2
        print(f"{r.branch} / {r.service}: {r.events:,} events and {saved.human(r.bytes)} of copied files")
        if args.yes:
            left = saved.delete(conn, args.db, r.branch, r.service)[2]
    if not args.yes:
        print("nothing was deleted; add --yes to delete this for good")
        return 0
    for path in left:
        print(f"could not delete {path}: another program may have it open", file=sys.stderr)
    print("deleted" if not left else "deleted, except the folders above")
    return int(bool(left))


def _convert(args) -> int:
    from .adapters.common import write_jsonl
    base = {}
    if args.kind == "pcap":
        from .adapters import pcap
        events, meta = pcap.convert(args.file, args.branch, args.service, keylog=args.tls_keylog, full=False)
        base = meta["base"]
        events += [meta["network"]] if meta["network"] else []
        header = [f"converted by nir from {meta['pcap']} sha256={meta['sha256']}"
                  + (f", decrypted with TLS key log {meta['keylog']}" if meta["keylog"] else ""),
                  f"dissector: {meta['tshark']}; {meta['packets']} dns/tcp packets read",
                  "frame numbers in 'detail' refer to the pcap above"]
        for w in meta["warnings"]:
            header.append(f"WARNING: the capture {w}; packets after the cut are missing")
            print(f"warning: {meta['pcap']} {w}; packets after the cut are missing", file=sys.stderr)
        for n in meta.get("notes", []) + meta["remarks"]:
            header.append(f"NOTE: {n}")
            print(f"note: {meta['pcap']}: {n}", file=sys.stderr)
    elif args.kind == "k6":
        from .adapters import k6
        events, meta = k6.convert(args.file, args.branch, args.service)
        header = [f"converted by nir from k6 --out json output {meta['k6_output']}",
                  f"{meta['requests']} request(s)"]
    elif args.kind == "blackbox":
        from .adapters import blackbox
        started = args.started_at
        rid = args.request_id[0] if args.request_id else None
        events, meta = blackbox.convert(args.file, args.branch, args.service, started, rid)
        header = [f"converted by nir from blackbox_exporter probe output {meta['probe']}",
                  f"target {meta['target']} probe_success={meta['success']}"]
    elif args.kind == "zeek":
        from .adapters import zeek
        events, meta = zeek.convert(args.file, args.branch, args.service)
        header = [f"converted by nir from Zeek logs in {meta['directory']}: "
                  + ", ".join(f"{v} sha256={meta['sha256'][k]}" for k, v in meta["logs"].items()),
                  f"{meta['requests']} HTTP request(s), {meta['dns_rows']} dns.log row(s); "
                  "'detail' cites the log line"]
    elif args.kind == "otel":
        from .adapters import otel
        events, meta = otel.convert(args.file, args.branch, args.service)
        header = [f"converted by nir from OTLP/JSON traces {meta['otel']} sha256={meta['sha256']}",
                  f"{meta['spans']} spans in {meta['traces']} traces; {meta['requests']} HTTP client request(s), "
                  f"{meta['server_spans']} server span(s); request_id = W3C trace id"]
    elif args.kind == "sysmon":
        from .adapters import sysmon
        from .ingest import sysmon_note
        events, meta = sysmon.convert(args.file, args.branch, args.service)
        header = [f"converted by nir from Sysmon export {meta['sysmon']} sha256={meta['sha256']}",
                  sysmon_note(meta) + "; 'detail' cites the record (line/item and EventRecordID)"]
        for n in meta["notes"]:
            print("note: " + n, file=sys.stderr)
    elif args.kind == "har":
        from .adapters import har
        events, meta = har.convert(args.file, args.branch, args.service)
        header = [f"converted by nir from HAR {meta['har']} produced by {meta['producer']}",
                  f"{meta['entries']} entries; detail fields hold the entry's JSON pointer"]
    else:
        from .adapters import curl
        started = args.started_at
        if started and not started.replace(".", "").isdigit():
            from .schema import parse_ts
            started = str(parse_ts(started) / 1_000_000)
        events, meta = curl.convert(args.file, args.branch, args.service, started, args.request_id)
        header = [f"converted by nir from curl --write-out %{{json}} output {meta['curl_output']}",
                  f"{meta['transfers']} transfer(s), run started at epoch {meta['started_at']}"]
    if args.out:
        with open(args.out, "w", encoding="utf-8", errors="surrogateescape") as fh:
            write_jsonl(events, fh, header, base)
        print(f"wrote {len(events)} events to {args.out}")
    else:
        write_jsonl(events, sys.stdout, header, base)
    return 0
