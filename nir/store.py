"""SQLite storage. Every stored row keeps its raw source line and file:line reference."""
from __future__ import annotations

import sqlite3

DDL = """
CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL UNIQUE,
    imported_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(id),
    line_no INTEGER NOT NULL,
    raw TEXT NOT NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    content_hash TEXT NOT NULL,
    event_id TEXT,
    ts TEXT NOT NULL,
    ts_us INTEGER NOT NULL,
    branch TEXT NOT NULL,
    service TEXT NOT NULL,
    request_id TEXT,
    conn_id TEXT,
    host TEXT,
    phase TEXT NOT NULL,
    edge TEXT NOT NULL,
    detail TEXT,
    observer TEXT,
    correlation TEXT,
    out_of_order INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS events_scope ON events(branch, service, ts_us);
CREATE TABLE IF NOT EXISTS duplicates (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(id),
    line_no INTEGER NOT NULL,
    raw TEXT NOT NULL,
    kept_event INTEGER NOT NULL REFERENCES events(id),
    payload_differs INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rejects (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(id),
    line_no INTEGER NOT NULL,
    raw TEXT NOT NULL,
    error TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS claims (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(id),
    line_no INTEGER NOT NULL,
    raw TEXT NOT NULL,
    ts TEXT NOT NULL,
    ts_us INTEGER NOT NULL,
    branch TEXT NOT NULL,
    service TEXT NOT NULL,
    request_id TEXT,
    asserted_phase TEXT,
    author TEXT NOT NULL,
    text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS networks (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(id),
    line_no INTEGER NOT NULL,
    raw TEXT NOT NULL,
    event_id TEXT NOT NULL,
    ts_us INTEGER NOT NULL,
    branch TEXT NOT NULL,
    service TEXT NOT NULL,
    UNIQUE (event_id, branch, service)
);
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(DDL)
    except BaseException:
        conn.close()   # a damaged file: Windows would not let anyone delete or replace it while it is open
        raise
    return conn
