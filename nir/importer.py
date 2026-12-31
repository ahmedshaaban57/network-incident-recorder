"""Import JSON-Lines event files into SQLite.

* Each line is validated against schema v1; bad lines go to `rejects`, never silently dropped.
* Duplicates (same event_id, or identical content when no event_id) go to `duplicates`
  with a pointer to the kept row, so they can be audited but never counted twice. Only when the
  new line is the kept event plus optional fields it lacked does it take the kept event's place.
* Lines whose timestamp is earlier than the previous event line in the same file are
  flagged `out_of_order` (they are still used; ordering is always re-derived from timestamps).
* Re-importing a file with identical bytes is a no-op.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import schema


@dataclass
class ImportResult:
    path: str
    skipped_already_imported: bool = False
    events: int = 0
    claims: int = 0
    duplicates: int = 0
    updated: int = 0      # known events that this file adds a newer optional field to
    rejects: int = 0
    out_of_order: int = 0
    reject_messages: list = field(default_factory=list)

    def summary(self) -> str:
        if self.skipped_already_imported:
            return f"{self.path}: already imported (same sha256), skipped"
        return (f"{self.path}: {self.events} events, {self.claims} claims, "
                f"{self.duplicates} duplicates ignored, {self.out_of_order} out of order, "
                f"{self.rejects} rejected"
                + (f", {self.updated} known events completed" if self.updated else ""))


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while block := fh.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def import_file(conn: sqlite3.Connection, path: str) -> ImportResult:
    sha = file_sha256(path)
    try:
        rel = os.path.relpath(path)
    except ValueError:  # Windows: the file is on another drive than the working folder
        rel = os.path.abspath(path)
    result = ImportResult(path=rel)
    if conn.execute("SELECT 1 FROM sources WHERE sha256 = ?", (sha,)).fetchone():
        result.skipped_already_imported = True
        return result

    # Read line by line, never the whole file: a big capture becomes more than 1 GB of JSON Lines.
    with (gzip.open if path.endswith(".gz") else open)(path, "rt", encoding="utf-8") as lines, conn:
        cur = conn.execute(
            "INSERT INTO sources(path, sha256, imported_at) VALUES (?, ?, ?)",
            (rel, sha, datetime.now(timezone.utc).isoformat(timespec="seconds")))
        source_id = cur.lastrowid
        prev_ts = None
        for line_no, raw in enumerate(lines, start=1):
            raw = raw.rstrip("\n")
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            try:
                rec = json.loads(raw)
                if isinstance(rec, dict) and rec.get("kind") == "claim":
                    _insert_claim(conn, source_id, line_no, raw, schema.normalise_claim(rec))
                    result.claims += 1
                    continue
                if isinstance(rec, dict) and rec.get("kind") == "network":
                    n = schema.normalise_network(rec)
                    # The same capture added again (for example now with its key log) replaces its record.
                    conn.execute("INSERT OR REPLACE INTO networks(source_id, line_no, raw, event_id, ts_us, branch,"
                                 " service) VALUES (?,?,?,?,?,?,?)",
                                 (source_id, line_no, raw, n["event_id"], n["ts_us"], n["branch"], n["service"]))
                    continue
                ev = schema.normalise_event(rec)
            except (json.JSONDecodeError, schema.SchemaError) as exc:
                conn.execute("INSERT INTO rejects(source_id, line_no, raw, error) VALUES (?,?,?,?)",
                             (source_id, line_no, raw, str(exc)))
                result.rejects += 1
                result.reject_messages.append(f"{rel}:{line_no}: {exc}")
                continue

            ooo = prev_ts is not None and ev["ts_us"] < prev_ts
            prev_ts = ev["ts_us"]
            chash = schema.content_hash(ev)
            key = schema.dedupe_key(ev, chash)
            kept = conn.execute("SELECT id, content_hash FROM events WHERE dedupe_key = ?",
                                (key,)).fetchone()
            if kept and _only_adds(conn, kept, ev):
                conn.execute("UPDATE events SET source_id = ?, line_no = ?, raw = ?, content_hash = ? WHERE id = ?",
                             (source_id, line_no, raw, chash, kept["id"]))
                result.updated += 1
                continue
            if kept:
                conn.execute(
                    "INSERT INTO duplicates(source_id, line_no, raw, kept_event, payload_differs)"
                    " VALUES (?,?,?,?,?)",
                    (source_id, line_no, raw, kept["id"], int(kept["content_hash"] != chash)))
                result.duplicates += 1
                continue
            conn.execute(
                "INSERT INTO events(source_id, line_no, raw, dedupe_key, content_hash, event_id,"
                " ts, ts_us, branch, service, request_id, conn_id, host, phase, edge, detail,"
                " observer, correlation, out_of_order) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (source_id, line_no, raw, key, chash, ev["event_id"], ev["ts"], ev["ts_us"],
                 ev["branch"], ev["service"], ev["request_id"], ev["conn_id"], ev["host"],
                 ev["phase"], ev["edge"], ev["detail"], ev["observer"], ev["correlation"],
                 int(ooo)))
            result.events += 1
            result.out_of_order += int(ooo)
    return result


def _only_adds(conn, kept, ev: dict) -> bool:
    """True if `ev` is the stored event plus optional fields it did not have: the same recording, read
    again by a newer version. Anything else that differs stays a duplicate."""
    old = json.loads(conn.execute("SELECT raw FROM events WHERE id = ?", (kept["id"],)).fetchone()["raw"])
    added = {k for k in schema.EXTENDED if ev.get(k) is not None and old.get(k) is None}
    return bool(added) and schema.content_hash({k: v for k, v in ev.items() if k not in added}) == kept["content_hash"]


def _insert_claim(conn, source_id, line_no, raw, c):
    conn.execute(
        "INSERT INTO claims(source_id, line_no, raw, ts, ts_us, branch, service, request_id,"
        " asserted_phase, author, text) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (source_id, line_no, raw, c["ts"], c["ts_us"], c["branch"], c["service"],
         c["request_id"], c["asserted_phase"], c["author"], c["text"]))
