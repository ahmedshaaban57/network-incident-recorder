"""One-step "add evidence": detect what a file is, convert it if needed, import it.

Used by `nir add FILE...` and by the web viewer's upload form. Each batch is copied into an
evidence folder next to the database (`<db>.evidence/<UTC time>-<id>/`), together with the JSONL
that nir derived from it, so every number in a report keeps pointing at a file that exists.

Recognised inputs (by content, not by file name):
  pcap      libpcap or pcapng magic bytes (needs TShark); a TLS key log in the same batch
            (SSLKEYLOGFILE lines) is used to read HTTPS
  har       JSON object with log.entries (browser DevTools, Playwright, mitmproxy)
  curl      JSON lines from `curl --write-out '%{json}'` (needs a start time: field or sidecar)
  k6        JSON lines from `k6 run --out json=...`
  blackbox  blackbox_exporter /probe output with probe_http_duration_seconds (needs a start time)
  zeek      conn.log / dns.log / http.log (TSV or JSON) in the same batch or zip
  otel      OTLP/JSON traces (resourceSpans), e.g. the OpenTelemetry Collector file exporter
  sysmon    Sysmon Event 3 / Event 22 records: XML (wevtutil, Event Viewer, Splunk), JSON
            (evtx_dump, Winlogbeat, PowerShell ConvertTo-Json) or EVTX (Windows only, via wevtutil)
  nir       nir's own schema-v1 JSONL (events and claims)
A .zip is unpacked first (no absolute paths or "..", size-capped).
"""
from __future__ import annotations

from collections.abc import Iterable
import gzip
import json
import os
import re
import zlib
import secrets
import shutil
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import importer

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
              b"\x0a\x0d\x0d\x0a")
KEYLOG = re.compile(rb"^(CLIENT_RANDOM|CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET|"
                    rb"CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0|EXPORTER_SECRET) ", re.M)
ZEEK_LOGS = ("conn", "dns", "http")
MAX_UNZIPPED = 1 << 30  # 1 GiB in total per zip


class IngestError(ValueError):
    pass


@dataclass
class Item:
    name: str
    kind: str | None = None
    events: int = 0
    claims: int = 0
    rejects: int = 0
    duplicates: int = 0
    note: str = ""
    error: str = ""
    jsonl: str | None = None
    reject_messages: list = field(default_factory=list)

    def line(self) -> str:
        if self.error:
            return f"{self.name}: ERROR {self.error}"
        if self.kind in ("keylog", "sidecar", "ignored"):
            return f"{self.name}: {self.note}"
        return (f"{self.name}: {self.kind}, {self.events} events, {self.claims} claims, "
                f"{self.duplicates} duplicates ignored, {self.rejects} rejected"
                + (f" ({self.note})" if self.note else ""))


def safe_name(name: str) -> str:
    base = os.path.basename(name.replace("\\", "/")) or "upload"
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._") or "upload"
    return base[:120]


def detect(path: str) -> str | None:
    """Return the kind of evidence in `path`, or None when it is not recognised."""
    with open(path, "rb") as fh:
        head = fh.read(65536)
    if head[:4] in PCAP_MAGIC:
        return "pcap"
    if head[:2] == b"PK":
        return "zip"
    if head[:2] == b"\x1f\x8b":   # Wireshark can save compressed captures; TShark opens them itself
        try:
            inner = zlib.decompressobj(31).decompress(head, 4)
        except zlib.error:
            inner = b""
        return "pcap" if inner in PCAP_MAGIC else None
    if head[:4] == ZSTD_MAGIC:       # Python before 3.14 cannot look inside, so the name decides
        return "pcap" if "cap" in os.path.basename(path).lower() else None
    if KEYLOG.search(head):
        return "keylog"
    from .adapters import sysmon
    if sysmon.sniff(head):
        return "sysmon"
    name = os.path.basename(path).lower()
    if name.endswith(".meta.json"):
        return "sidecar"
    if b"probe_http_duration_seconds" in head:
        return "blackbox"
    text = head.decode("utf-8", "replace").lstrip("﻿")
    stem = name.split(".")[0]
    if text.startswith("#separator") or (stem in ZEEK_LOGS and '"uid"' in text[:2000]):
        return "zeek"
    whole = _json_document(path)
    if isinstance(whole, dict):
        if isinstance(whole.get("log"), dict) and "entries" in whole["log"]:
            return "har"
        if "resourceSpans" in whole:
            return "otel"
    first = _first_json_line(text)
    if isinstance(first, dict):
        if "resourceSpans" in first:
            return "otel"
        if "time_namelookup" in first or "time_appconnect" in first:
            return "curl"
        if first.get("type") in ("Metric", "Point") and "metric" in first:
            return "k6"
        if "phase" in first or first.get("kind") in ("event", "claim"):
            return "nir"
    return None


def _json_document(path: str):
    try:
        if os.path.getsize(path) > 512 * 1024 * 1024:
            return None
        with open(path, encoding="utf-8-sig") as fh:
            return json.load(fh)
    except (ValueError, UnicodeDecodeError):
        return None


def _first_json_line(text: str):
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            return json.loads(s)
        except ValueError:
            return None
    return None


def evidence_dir(db: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    d = os.path.join(os.path.abspath(db) + ".evidence", f"{stamp}-{secrets.token_hex(3)}")
    os.makedirs(d, exist_ok=False)
    return d


def unzip(path: str, dest: str) -> list[str]:
    out, total = [], 0
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/") or ":" in name:
                raise IngestError(f"unsafe path in zip: {info.filename!r}")
            total += info.file_size
            if total > MAX_UNZIPPED:
                raise IngestError("zip expands to more than 1 GiB")
            target = os.path.join(dest, safe_name(name))
            n = 2
            while os.path.exists(target):
                root, ext = os.path.splitext(safe_name(name))
                target = os.path.join(dest, f"{root}-{n}{ext}")
                n += 1
            with zf.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            out.append(target)
    return out


def add_files(conn, db: str, files: list[tuple[str, str]], branch: str, service: str,
              started_at: str | None = None, move: bool = False) -> list[Item]:
    """files: (display name, path on disk). The files are copied (or moved) into a new evidence folder."""
    if not branch or not service:
        raise IngestError("branch and service are required")
    folder = evidence_dir(db)
    paths = []
    for name, src in files:
        dst = os.path.join(folder, safe_name(name))
        n = 2
        while os.path.exists(dst):
            root, ext = os.path.splitext(safe_name(name))
            dst = os.path.join(folder, f"{root}-{n}{ext}")
            n += 1
        (shutil.move if move else shutil.copyfile)(src, dst)
        paths.append(dst)
    return ingest_folder(conn, folder, paths, branch, service, started_at)


def ingest_folder(conn, folder: str, paths: list[str], branch: str, service: str,
                  started_at: str | None = None) -> list[Item]:
    items: list[Item] = []
    kinds: dict[str, str | None] = {}
    queue = list(paths)
    while queue:
        p = queue.pop(0)
        k = detect(p)
        if k == "zip":
            item = Item(os.path.basename(p), "ignored", note="zip unpacked")
            try:
                sub = os.path.join(folder, os.path.splitext(os.path.basename(p))[0] + "-unzipped")
                os.makedirs(sub, exist_ok=True)
                queue.extend(unzip(p, sub))
            except (IngestError, zipfile.BadZipFile) as exc:
                item.kind, item.error = "zip", str(exc)
            items.append(item)
            continue
        kinds[p] = k
    keylogs = [p for p, k in kinds.items() if k == "keylog"]
    zeek_groups: dict[str, list[str]] = {}
    for p, k in kinds.items():
        if k == "zeek":
            if os.path.basename(p).split(".")[0] in ZEEK_LOGS:
                zeek_groups.setdefault(os.path.dirname(p), []).append(p)
            else:
                items.append(Item(os.path.relpath(p, folder), "ignored",
                                  note="Zeek log not used (nir reads conn, dns and http logs)"))
    for p, k in kinds.items():
        name = os.path.relpath(p, folder)
        if k == "keylog":
            items.append(Item(name, "keylog", note="TLS key log, used to read HTTPS in the pcaps of this batch"))
            continue
        if k == "sidecar":
            items.append(Item(name, "sidecar", note="start time / request ids for the file with the same name"))
            continue
        if k == "zeek":
            continue
        if k is None:
            items.append(Item(name, "ignored", note="not a recognised evidence format; skipped"))
            continue
        items.append(_convert_and_import(conn, p, name, k, branch, service, started_at, keylogs))
    for d, logs in zeek_groups.items():
        name = os.path.relpath(d, folder) if d != folder else "zeek logs"
        if len(logs) > len({os.path.basename(x).split(".")[0] for x in logs}):
            items.append(Item(name, "zeek", error="more than one log of the same type; upload one Zeek run per batch"))
            continue
        items.append(_convert_and_import(conn, d, name, "zeek", branch, service, started_at, keylogs))
    return items


def _convert_and_import(conn, path, name, kind, branch, service, started_at, keylogs) -> Item:
    item = Item(name, kind)
    try:
        if kind == "nir":
            out = path
        else:
            events, note = convert(kind, path, branch, service, started_at, keylogs)
            item.note = note
            from .adapters.common import write_jsonl
            out = (path.rstrip("/\\") + ".nir.jsonl")
            with open(out, "w", encoding="utf-8", errors="surrogateescape") as fh:
                write_jsonl(events, fh, [f"converted by nir from {name} ({kind}); {note}"])
            out = _smaller(out)
        res = importer.import_file(conn, out)
        item.jsonl = out
        if res.skipped_already_imported:
            item.note = (item.note + "; " if item.note else "") + "already imported before (same content), skipped"
        item.events, item.claims, item.rejects, item.duplicates = res.events, res.claims, res.rejects, res.duplicates
        item.reject_messages = res.reject_messages
        if res.updated:
            item.note = (item.note + "; " if item.note else "") + f"{res.updated} known events completed with newer details"
    except Exception as exc:  # report per file; one bad file must not stop the batch
        item.error = f"{type(exc).__name__}: {exc}"
    return item


def _smaller(path: str) -> str:
    """A big converted file takes about 30 times less room as .gz (its lines are much alike) and keeps its
    line numbers. A small one stays plain text, so anyone can open it."""
    if os.path.getsize(path) <= 1 << 20:
        return path
    with open(path, "rb") as src, open(path + ".gz", "wb") as fh, gzip.GzipFile("", "wb", 6, fh, mtime=0) as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
    os.remove(path)
    return path + ".gz"


def convert(kind, path, branch, service, started_at=None, keylogs=()) -> tuple[Iterable, str]:
    if kind == "pcap":
        from .adapters import pcap
        keylog = keylogs[0] if keylogs else None
        if len(keylogs) > 1:
            keylog = _merge_keylogs(keylogs, path)
        events, meta = pcap.convert(path, branch, service, keylog=keylog, full=False)
        events += [meta["network"]] if meta["network"] else []
        return ({**meta["base"], **e} for e in events), (f"{meta['tshark']}" + (", decrypted with the TLS key log" if keylog else "")
                        + "".join(f"; WARNING: the capture {w}, packets after the cut are missing"
                                  for w in meta["warnings"])
                        + "".join(f"; NOTE: {n}" for n in meta.get("notes", []) + meta["remarks"]))
    if kind == "har":
        from .adapters import har
        events, meta = har.convert(path, branch, service)
        return events, f"HAR from {meta['producer']}, {meta['entries']} entries"
    if kind == "curl":
        from .adapters import curl
        events, meta = curl.convert(path, branch, service, started_at)
        return events, f"{meta['transfers']} transfer(s)"
    if kind == "k6":
        from .adapters import k6
        events, meta = k6.convert(path, branch, service)
        return events, f"{meta['requests']} request(s)"
    if kind == "blackbox":
        from .adapters import blackbox
        events, meta = blackbox.convert(path, branch, service, started_at)
        return events, f"probe of {meta['target']}"
    if kind == "zeek":
        from .adapters import zeek
        events, meta = zeek.convert(path, branch, service)
        return events, f"{meta['requests']} HTTP request(s), {meta['dns_rows']} dns.log row(s)"
    if kind == "otel":
        from .adapters import otel
        events, meta = otel.convert(path, branch, service)
        return events, f"{meta['spans']} span(s), {meta['traces']} trace(s)"
    if kind == "sysmon":
        from .adapters import sysmon
        events, meta = sysmon.convert(path, branch, service)
        return events, sysmon_note(meta)
    raise IngestError(f"no converter for {kind}")


def sysmon_note(meta) -> str:
    s = (f"Sysmon {meta['format']}: {meta['event3']} Event 3, {meta['event22']} Event 22, "
         f"{meta['joined_dns']} lookup(s) joined to a connection")
    skipped = [f"{meta[k]} {label}" for k, label in (("inbound", "inbound"), ("udp", "UDP"),
               ("other", "other event(s)"), ("unreadable", "unreadable"), ("no_time", "without time"))
               if meta[k]]
    return s + (f"; not converted: {', '.join(skipped)}" if skipped else "")


def _merge_keylogs(keylogs, pcap_path) -> str:
    out = pcap_path + ".keylog.txt"
    with open(out, "wb") as dst:
        for k in keylogs:
            with open(k, "rb") as src:
                dst.write(src.read().rstrip(b"\r\n") + b"\n")
    return out
