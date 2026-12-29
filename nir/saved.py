"""What is stored on this computer, and deleting it: `nir data`, `nir delete`, and the "Saved data" page.

An incident is a (branch, service) pair. Its rows are in the database; the copies of its files (captures can
hold passwords, a TLS key log opens HTTPS) are in `<db>.evidence/<UTC time>-<id>/`, one folder per batch.
A folder goes only when no other incident still uses it, and nothing outside that place is ever touched:
the files the reader added stay where they were.
"""
from __future__ import annotations

import os
import re
import shutil
import time
from dataclasses import dataclass

_FOLDER = re.compile(r"\.evidence[/\\](\d{8}T\d{6}Z-[0-9a-f]{6})[/\\]")
_NAME = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{6}")
STILL_WRITING_S = 3600   # a folder without an incident may be a file that is being read right now
_ROWS = ("events", "claims", "networks")


@dataclass
class Incident:
    branch: str
    service: str
    events: int
    first: str
    last: str
    folders: list      # evidence folders on disk that hold its files
    bytes: int


def root(db: str) -> str:
    return os.path.abspath(db) + ".evidence"


def _size(path: str) -> int:
    total = 0
    for folder, _, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(folder, n)).st_size
            except OSError:   # deleted meanwhile
                pass
    return total


def _on_disk(db: str) -> set:
    try:
        return {e.name for e in os.scandir(root(db)) if _NAME.fullmatch(e.name) and e.is_dir(follow_symlinks=False)}
    except OSError:
        return set()


def _folder_of(path: str) -> str | None:
    m = _FOLDER.search(path)
    return m[1] if m else None


def _used(conn, where: str = "", args: tuple = ()) -> set:
    """Evidence folders of the sources that still have rows (of one incident, with `where`)."""
    out = set()
    for table in _ROWS:
        out |= {_folder_of(r["path"]) for r in conn.execute(
            f"SELECT DISTINCT s.path AS path FROM {table} t JOIN sources s ON s.id = t.source_id {where}", args)}
    return out - {None}


def database_bytes(db: str) -> int:
    return sum(os.path.getsize(p) for p in (db, db + "-journal", db + "-wal") if os.path.exists(p))


def incidents(conn, db: str) -> list:
    disk, sizes, out = _on_disk(db), {}, []
    for r in conn.execute("SELECT branch, service, COUNT(*) AS n, MIN(ts) AS lo, MAX(ts) AS hi FROM events "
                          "GROUP BY branch, service ORDER BY branch, service").fetchall():
        folders = sorted(_used(conn, "WHERE t.branch = ? AND t.service = ?", (r["branch"], r["service"])) & disk)
        for f in folders:
            if f not in sizes:
                sizes[f] = _size(os.path.join(root(db), f))
        out.append(Incident(r["branch"], r["service"], r["n"], r["lo"], r["hi"], folders, sum(sizes[f] for f in folders)))
    return out


def leftovers(conn, db: str) -> tuple:
    """(folders, bytes) of copies that no incident uses: a file that could not be read, or one added twice."""
    now, out = time.time(), []
    for f in sorted(_on_disk(db) - _used(conn)):
        if now - os.path.getmtime(os.path.join(root(db), f)) > STILL_WRITING_S:
            out.append(f)
    return out, sum(_size(os.path.join(root(db), f)) for f in out)


def _remove(db: str, folders) -> list:
    """Delete these evidence folders; returns the ones that could not be deleted (open in another program)."""
    left = []
    for f in folders:
        path = os.path.join(root(db), f)
        shutil.rmtree(path, ignore_errors=True)
        if os.path.exists(path):
            left.append(path)
    return left


def delete(conn, db: str, branch: str, service: str) -> tuple:
    """Delete one incident for good. Returns (events deleted, folders deleted, paths that could not be deleted)."""
    scope = (branch, service)
    before = _used(conn, "WHERE t.branch = ? AND t.service = ?", scope)
    with conn:
        touched = {r[0] for table in _ROWS for r in conn.execute(
            f"SELECT DISTINCT source_id FROM {table} WHERE branch = ? AND service = ?", scope)}
        touched |= {r[0] for r in conn.execute(
            "SELECT DISTINCT d.source_id FROM duplicates d JOIN events e ON e.id = d.kept_event "
            "WHERE e.branch = ? AND e.service = ?", scope)}
        conn.execute("DELETE FROM duplicates WHERE kept_event IN "
                     "(SELECT id FROM events WHERE branch = ? AND service = ?)", scope)
        events = conn.execute("DELETE FROM events WHERE branch = ? AND service = ?", scope).rowcount
        for table in ("claims", "networks"):
            conn.execute(f"DELETE FROM {table} WHERE branch = ? AND service = ?", scope)
        for source in touched:   # a source without any row left goes too, so the same file can be added again
            if not any(conn.execute(f"SELECT 1 FROM {t} WHERE source_id = ? LIMIT 1", (source,)).fetchone()
                       for t in _ROWS + ("duplicates",)):
                before.add(_folder_of(conn.execute("SELECT path FROM sources WHERE id = ?", (source,)).fetchone()[0]))
                conn.execute("DELETE FROM rejects WHERE source_id = ?", (source,))
                conn.execute("DELETE FROM sources WHERE id = ?", (source,))
    conn.execute("VACUUM")   # otherwise the deleted text stays inside the database file
    gone = ((before - {None}) - _used(conn)) & _on_disk(db)
    left = _remove(db, sorted(gone))
    return events, len(gone) - len(left), left


def delete_leftovers(conn, db: str) -> tuple:
    """(folders deleted, paths that could not be deleted)"""
    folders, _ = leftovers(conn, db)
    left = _remove(db, folders)
    return len(folders) - len(left), left


def human(n: int) -> str:
    if n < 1 << 20:
        return f"{max(1, round(n / 1024)) if n else 0:,} KB"
    return f"{n / (1 << 20):,.1f} MB" if n < 1 << 30 else f"{n / (1 << 30):,.2f} GB"
