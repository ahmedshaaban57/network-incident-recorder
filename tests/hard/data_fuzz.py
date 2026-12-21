"""Fuzzing every NIR importer through the CLI (stdlib only, own mutator, fixed seed).

PASS  = exit 0, or non-zero with a non-empty message on stderr/stdout and no Python traceback.
FAIL  = traceback, hang (> TIMEOUT s), death by signal, or non-zero exit with no message at all.
A converter that exits 0 must also produce JSONL that `nir import` + `nir timeline` accept
(same PASS/FAIL rule), otherwise the failing step is reported.
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TIMEOUT = 60
SEED = 20261220
BRANCH, SERVICE = "fuzz-branch", "fuzz-svc"


def _p(*parts):
    return os.path.join(ROOT, *parts)


# kind -> (cli kind or None for `nir add`, seed files (relative), extra convert args, needs tshark)
SEEDS = {
    "pcap": ("pcap", ["fixtures/lab-capture/capture.pcap"], [], True),
    "curl": ("curl", ["evidence/lab/curl-lab-001.json"], ["--started-at", "2026-12-12T01:39:57Z"], False),
    "har": ("har", ["evidence/lab-har/mitmproxy.har", "evidence/lab-browser/chrome.har"], [], False),
    "k6": ("k6", ["evidence/compare/k6-out.json"], [], False),
    "blackbox": ("blackbox", ["evidence/compare/bbe-001.prom"], ["--started-at", "1797040581.5"], False),
    "zeek": ("zeek", ["evidence/zeek/lab"], [], False),
    "otel": ("otel", ["evidence/lab-otel/otel-traces.jsonl"], [], False),
    "sysmon": ("sysmon", ["fixtures/sysmon/attack_data/vbc_dns_query.log",
                          "fixtures/sysmon/attack_data/sysmon_scanning_events.log"], [], False),
    "events-jsonl": ("import", ["fixtures/incident-2026-12-10/proxy.jsonl", "fixtures/incident-2026-12-10/client_trace.jsonl"], [], False),
    "claims-jsonl": ("import", ["fixtures/incident-2026-12-10/claims.jsonl"], [], False),
    "add-autodetect": ("add", ["fixtures/lab-capture/capture.pcap", "evidence/lab-har/mitmproxy.har",
                               "evidence/lab/curl-lab-001.json", "evidence/compare/k6-out.json",
                               "evidence/compare/bbe-001.prom", "evidence/lab-otel/otel-traces.jsonl",
                               "fixtures/sysmon/attack_data/vbc_dns_query.log",
                               "fixtures/incident-2026-12-10/proxy.jsonl", "evidence/zeek/lab/conn.log",
                               "evidence/lab-tls/tls-keylog.txt"], [], False),
}

JUNK_VALUES = [None, "", " ", "x" * 5000, -1, 0, 1, -1.5e9, 1e308, 1e999, 2 ** 70, 10 ** 400, True, False,
               [], {}, [[]], {"a": {}}, "NaN", float("nan"), float("inf"), "0000-00-00T00:00:00Z",
               "9999-12-31T23:59:59.999999Z", "2026-13-45T99:99:99Z", "\u0000", "\ud800", "-0", 1e-320,
               -2 ** 63, 2 ** 64, "1e999", "١٢٣"]


def _walk(obj, path=()):
    yield path, obj
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, path + (i,))


def _set(obj, path, value, delete=False):
    cur = obj
    for k in path[:-1]:
        cur = cur[k]
    if delete:
        if isinstance(cur, dict):
            del cur[path[-1]]
        else:
            cur.pop(path[-1])
    else:
        cur[path[-1]] = value


def _json_mutate(rng, data: bytes):
    """Structured mutation of one JSON document (or one line of a JSONL file)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = text.split("\n")
    idx = [i for i, l in enumerate(lines) if l.strip().startswith(("{", "["))]
    whole = None
    if not idx:
        return None
    if len(idx) == 1 and len(lines) == 1:
        pass
    elif text.lstrip().startswith(("{", "[")) and len(idx) > 1:
        try:   # pretty-printed single document
            whole = json.loads(text)
        except ValueError:
            whole = None
    target_obj = whole
    li = None
    if target_obj is None:
        li = rng.choice(idx)
        try:
            target_obj = json.loads(lines[li])
        except ValueError:
            return None
    nodes = [p for p, _ in _walk(target_obj) if p]
    if not nodes:
        return None
    path = rng.choice(nodes)
    how = rng.choice(["wrong", "wrong", "delete", "duplicate-key", "deepen"])
    name = f"json-{how}"
    if how == "delete":
        _set(target_obj, path, None, delete=True)
        out = json.dumps(target_obj)
    elif how == "deepen":
        depth = rng.choice([50, 1000, 100000])
        _set(target_obj, path, json.loads("1") if False else None)
        out = json.dumps(target_obj).replace("null", "[" * depth + "]" * depth, 1)
        name += f"-{depth}"
    elif how == "duplicate-key" and isinstance(path[-1], str):
        out = json.dumps(target_obj)
        key = json.dumps(path[-1])
        junk = json.dumps(rng.choice(JUNK_VALUES))
        out = out.replace(key + ":", key + ": " + junk + ", " + key + ":", 1)
    else:
        v = rng.choice(JUNK_VALUES)
        _set(target_obj, path, v)
        out = json.dumps(target_obj)   # allow_nan default: emits NaN/Infinity (invalid JSON, like real exporters)
        name = "json-wrong-type"
    if whole is not None:
        return name, out.encode()
    lines[li] = out
    return name, "\n".join(lines).encode()


def _text_mutate(rng, data: bytes):
    lines = data.split(b"\n")
    if len(lines) < 3:
        return None
    how = rng.choice(["del-line", "dup-line", "swap-lines", "junk-field", "empty-field", "cut-line"])
    i = rng.randrange(len(lines))
    if how == "del-line":
        del lines[i]
    elif how == "dup-line":
        lines.insert(i, lines[i])
    elif how == "swap-lines":
        j = rng.randrange(len(lines))
        lines[i], lines[j] = lines[j], lines[i]
    elif how == "cut-line":
        lines[i] = lines[i][:rng.randrange(len(lines[i]) + 1)]
    else:
        sep = b"\t" if b"\t" in lines[i] else (b" " if b" " in lines[i] else b",")
        parts = lines[i].split(sep)
        j = rng.randrange(len(parts))
        parts[j] = b"" if how == "empty-field" else rng.choice(
            [b"-", b"nan", b"-1", b"1e999", b"99999999999999999999", b"\xff\xfe", b"(empty)", b"0", b"9" * 400])
        lines[i] = sep.join(parts)
    return "text-" + how, b"\n".join(lines)


def _generic(rng, data: bytes):
    how = rng.choice(["empty", "random", "bitflip", "bitflip", "truncate", "truncate", "bad-utf8", "bom",
                      "long-line", "deep-nesting", "header-only", "zeros", "append-garbage", "nul-bytes"])
    if how == "empty":
        return how, b""
    if how == "random":
        return how, bytes(rng.getrandbits(8) for _ in range(rng.choice([1, 16, 200, 4096])))
    if how == "bitflip":
        b = bytearray(data)
        for _ in range(rng.choice([1, 3, 20])):
            if b:
                b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        return how, bytes(b)
    if how == "truncate":
        return how, data[:rng.randrange(len(data) + 1)]
    if how == "bad-utf8":
        b = bytearray(data)
        for _ in range(rng.choice([1, 5])):
            if b:
                b.insert(rng.randrange(len(b)), rng.choice([0xff, 0xfe, 0xc0, 0x80, 0xed]))
        return how, bytes(b)
    if how == "bom":
        return how, rng.choice([b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"]) + data
    if how == "long-line":
        return how, data + (b"A" * rng.choice([100000, 5_000_000])) + b"\n"
    if how == "deep-nesting":
        n = 100000
        return how, rng.choice([b"[" * n, b'{"a":' * n, b"[" * n + b"]" * n, b'{"a":' * n + b"1" + b"}" * n])
    if how == "header-only":
        return how, data[:rng.choice([4, 8, 24, 40])]
    if how == "zeros":
        return how, b"\x00" * rng.choice([1, 100, 100000])
    if how == "nul-bytes":
        b = bytearray(data)
        for _ in range(5):
            if b:
                b[rng.randrange(len(b))] = 0
        return how, bytes(b)
    return how, data + bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 200)))


def mutate(rng, data: bytes, structured: bool):
    """Return (mutation name, bytes). ~45 % structure aware when the format allows it."""
    if structured and rng.random() < 0.7:
        r = _json_mutate(rng, data) if rng.random() < 0.6 else _text_mutate(rng, data)
        if r is None:
            r = _text_mutate(rng, data) or _json_mutate(rng, data)
        if r is not None:
            return r
    return _generic(rng, data)


def _run(cmd, cwd, timeout=TIMEOUT):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=timeout,
                           env={**os.environ, "PYTHONPATH": ROOT, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"})
    except subprocess.TimeoutExpired:
        return None, "", f"hang: no exit after {timeout} s"
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def judge(step, rc, out, err):
    """Return (ok, reason)."""
    if rc is None:
        return False, f"{step}: {err}"
    if "Traceback (most recent call last)" in err or "Traceback (most recent call last)" in out:
        last = [l for l in (err or out).strip().splitlines() if l.strip()][-1][:200]
        return False, f"{step}: Python traceback: {last}"
    if rc < 0:
        return False, f"{step}: killed by signal {-rc}"
    if rc != 0 and not (err.strip() or out.strip()):
        return False, f"{step}: exit {rc} with no message"
    return True, ""


def traceback_site(text):
    """file:line of the innermost nir frame of a traceback, for the root-cause note."""
    frames = re.findall(r'File "([^"]*[/\\]nir[/\\][^"]+)", line (\d+), in (\S+)', text)
    if not frames:
        return ""
    f, ln, fn = frames[-1]
    return f"{f[f.rindex('nir'):].replace(chr(92), '/')}:{ln} in {fn}"


def one_case(kind, i, work_root, seed=SEED, timeout=TIMEOUT):
    cli, seeds, extra, needs_tshark = SEEDS[kind]
    rng = random.Random(f"{seed}/{kind}/{i}")
    seed_rel = rng.choice(seeds)
    src = _p(*seed_rel.split("/"))
    work = tempfile.mkdtemp(prefix=f"{kind}-{i}-", dir=work_root)
    try:
        if os.path.isdir(src):   # zeek: mutate one of conn/dns/http, copy the others
            d = os.path.join(work, "in")
            os.makedirs(d)
            for n in ("conn.log", "dns.log", "http.log"):
                shutil.copy(os.path.join(src, n), d)
            tgt = os.path.join(d, rng.choice(["conn.log", "dns.log", "http.log"]))
            with open(tgt, "rb") as fh:
                data = fh.read()
            mname, mdata = mutate(rng, data, structured=True)
            with open(tgt, "wb") as fh:
                fh.write(mdata)
            infile = d
            desc = f"{seed_rel}/{os.path.basename(tgt)}"
        else:
            with open(src, "rb") as fh:
                data = fh.read()
            structured = not seed_rel.endswith(".pcap")
            mname, mdata = mutate(rng, data, structured)
            infile = os.path.join(work, os.path.basename(seed_rel))
            with open(infile, "wb") as fh:
                fh.write(mdata)
            desc = seed_rel
        info = {"kind": kind, "iteration": i, "seed_file": desc, "mutation": mname, "bytes": len(mdata)}
        py = sys.executable
        db = os.path.join(work, "t.db")
        base = [py, "-m", "nir", "--db", db]
        steps = []
        if cli in ("import",):
            steps.append(("import", base + ["import", infile]))
        elif cli == "add":
            files = [infile]
            if "tls-keylog" in desc or "conn.log" in desc:
                pass
            steps.append(("add", base + ["add", infile, "--branch", BRANCH, "--service", SERVICE]))
        else:
            out = os.path.join(work, "out.jsonl")
            steps.append(("convert", base + ["convert", cli, infile, "--branch", BRANCH, "--service", SERVICE,
                                             "--out", out] + extra))
        for step, cmd in steps:
            rc, o, e = _run(cmd, work, timeout)
            info["exit"] = rc
            ok, why = judge(step, rc, o, e)
            if not ok:
                info.update(status="FAIL", reason=why, site=traceback_site(e or o))
                keep = os.path.join(work_root, "_failures")
                os.makedirs(keep, exist_ok=True)
                dst = os.path.join(keep, f"{kind}-{i}-{mname}-{os.path.basename(infile)}")
                if os.path.isdir(infile):
                    shutil.copytree(infile, dst, dirs_exist_ok=True)
                else:
                    shutil.copy(infile, dst)
                info["saved_input"] = dst
                return info
            if rc != 0:
                info["message"] = (e.strip() or o.strip()).splitlines()[0][:160]
                info["multiline_message"] = len((e.strip() or o.strip()).splitlines()) > 1
            elif step == "convert":
                # the converted output must be importable and produce a timeline
                for st2, cmd2 in (("import", base + ["import", out]),
                                  ("timeline", base + ["timeline", "--branch", BRANCH, "--service", SERVICE])):
                    rc2, o2, e2 = _run(cmd2, work, timeout)
                    ok2, why2 = judge(st2, rc2, o2, e2)
                    if not ok2:
                        info.update(status="FAIL", reason="after successful convert, " + why2, site=traceback_site(e2 or o2))
                        return info
        info["status"] = "PASS"
        return info
    finally:
        shutil.rmtree(work, ignore_errors=True) if os.environ.get("NIR_HARD_KEEP") is None else None


def run_kind(kind, iterations, work_root, jobs=4, timeout=TIMEOUT):
    cli, seeds, extra, needs_tshark = SEEDS[kind]
    if needs_tshark and not (shutil.which("tshark") or os.environ.get("NIR_TSHARK")):
        return [{"kind": kind, "iteration": None, "status": "NOT RUN", "reason": "tshark not found (pcap importer needs it)"}]
    with ThreadPoolExecutor(jobs) as ex:
        return list(ex.map(lambda i: one_case(kind, i, work_root, timeout=timeout), range(iterations)))


def run_all(iterations, work_root, kinds=None, jobs=4):
    out = {}
    for kind in kinds or SEEDS:
        out[kind] = run_kind(kind, iterations, work_root, jobs)
    return out
