"""Pages, sentences and files that everyday use rarely reaches. A crash in one of them (two sources that disagree about
the slow step) stayed unseen until every documented command was run by hand, so each gets a test here."""
import ast
import contextlib
import glob
import html
import http.client
import io
import json
import os
import re
import string
import struct
import tempfile
import threading
import unittest
import urllib.parse
import zipfile
from http.server import ThreadingHTTPServer
from unittest import mock

import pcapgen as g
from helpers import HAVE_TSHARK, ROOT
from nir import cli, gui, i18n, importer, ingest, netui, report, saved, savedui, store, web
from nir.adapters import k6, pcap, pcap_split, pcap_streams
from nir.network import Network, Server
from nir.timeline import analyse


def ev(ts, phase, edge, rid="r1", **more):
    return {"ts": f"2026-12-10T09:00:{ts:06.3f}Z", "branch": "b", "service": "s", "request_id": rid, "phase": phase, "edge": edge, **more}


class Sentences(unittest.TestCase):
    def test_every_sentence_gets_exactly_the_values_it_names(self):
        """tr("... {ms} ...", ms=...): a missing value is a crash that only the reader with that case would see."""
        checked = 0
        for path in glob.glob(os.path.join(ROOT, "nir", "**", "*.py"), recursive=True):
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for call in ast.walk(tree):
                if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "tr" and call.args):
                    continue
                if any(k.arg is None for k in call.keywords):   # tr(text, **values)
                    continue
                given = {k.arg for k in call.keywords}
                choices = [call.args[0].body, call.args[0].orelse] if isinstance(call.args[0], ast.IfExp) else [call.args[0]]
                for text in choices:
                    if isinstance(text, ast.Constant):
                        named = {f for _, f, _, _ in string.Formatter().parse(text.value) if f is not None} if given else set()
                        self.assertEqual(named, given, f"{os.path.basename(path)}:{call.lineno}")
                        self.assertTrue(given or "{" not in text.value, f"{os.path.basename(path)}:{call.lineno}")
                        checked += 1
        self.assertGreater(checked, 300)

    def test_any_value_name_can_be_used(self):
        self.assertEqual(i18n.tr("Note: {text}.", text="x"), "Note: x.")


class Stored(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp, self.db = tmp.name, os.path.join(tmp.name, "x.db")
        self.conn = store.connect(self.db)
        self.addCleanup(self.conn.close)

    def file(self, name, *records):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in records))
        return path

    def analysis(self, *records):
        importer.import_file(self.conn, self.file("e.jsonl", *records))
        return analyse(self.conn, "b", "s")

    def every_view(self, a):
        """The answer in all its forms and both languages; returns the English text of all of them together."""
        out = [report.render_text(a), report.render_markdown(a), report.render_json(a), json.dumps(gui.simple_answer(a))]
        for lang in ("ar", "en"):
            i18n.use(lang)
            try:
                pages = [web.page_index(self.db, {"branch": "b", "service": "s", "view": v}) for v in ("", "details")]
            finally:
                i18n.use("en")
        return "\n".join(out + pages)

    def test_two_sources_that_disagree(self):
        a = self.analysis(ev(0, "app", "start", observer="browser"), ev(3, "app", "end", observer="browser"),
                          ev(0, "app", "start", observer="proxy"), ev(2, "app", "end", observer="proxy"))
        text = self.every_view(a)
        self.assertIn("Note: sources disagree:", a.requests[0].finding)
        self.assertIn("disagree", report.render_markdown(a))
        self.assertIn("3000.0 ms", text)

    def test_an_end_before_its_start_is_no_number(self):
        a = self.analysis(ev(5, "app", "start"), ev(2, "app", "end"))
        self.assertEqual((a.requests[0].phases["app"].status, a.requests[0].phases["app"].duration_ms), ("ambiguous", None))
        self.assertIs(gui.simple_answer(a)["slow"], False)
        text = self.every_view(a)
        self.assertFalse([n for n in ("-3000", "-3,000", "3,000 ms") if n in text])

    def test_a_step_said_to_be_skipped_and_begun_is_no_number(self):
        for edges in (("start",), ("end",), ("start", "end")):
            with self.subTest(edges):
                rid = "-".join(edges)
                a = self.analysis(ev(0, "tcp", "skipped", rid), *(ev(1 + i, "tcp", e, rid) for i, e in enumerate(edges)))
                ph = next(t for t in a.requests if t.request_id == rid).phases["tcp"]
                self.assertEqual((ph.status, ph.duration_ms), ("ambiguous", None))

    def test_how_far_apart_two_clocks_are(self):
        a = self.analysis(*(ev(at + (0.25 if who == "server" else 0), "app", edge, observer=who)
                            for who in ("client", "server") for at, edge in ((5, "start"), (7, "end"))))
        off, = a.clock_offsets
        self.assertEqual((off["samples"], abs(off["median_ms"]), off["min_ms"], off["max_ms"]), (2, 250.0, off["median_ms"], off["median_ms"]))
        self.assertEqual(off["median_ms"] > 0, off["observer"] == "server")   # which of the two is ahead
        self.assertIn("Clock offset", self.every_view(a))

    def test_only_duplicates_inside_the_time_window_are_listed(self):
        twice = [ev(at, "app", edge, rid) for at, edge, rid in ((1, "start", "r1"), (2, "end", "r1"), (31, "start", "r2"), (32, "end", "r2"))]
        self.assertEqual(len(self.analysis(*twice, *twice).duplicates), 4)
        for since, until, n in (("10", None, 2), (None, "10", 2), ("31", "31", 1), ("40", None, 0)):
            stamp = lambda x: x and f"2026-12-10T09:00:{x}Z"  # noqa: E731
            self.assertEqual(len(analyse(self.conn, "b", "s", stamp(since), stamp(until)).duplicates), n, (since, until))

    def test_the_details_page_draws_to_scale_and_claims_nothing_missing(self):
        importer.import_file(self.conn, self.file("e.jsonl", ev(0, "tcp", "start"), ev(1, "tcp", "end"), ev(1, "app", "start"), ev(4, "app", "end")))
        page = web.page_index(self.db, {"branch": "b", "service": "s", "view": "details"})
        self.assertNotIn("nothing recorded", page)
        self.assertNotIn("No requests in this scope", page)
        self.assertIn("How to get this next time:", page)
        bars = [tuple(map(float, m)) for m in re.findall(r'<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" height="[\d.]+" rx="4"', page)]
        (x1, y1, w1), (x2, y2, w2) = bars
        self.assertAlmostEqual(w2 / w1, 3, places=1)            # 3 seconds beside 1 second
        self.assertAlmostEqual(x2, x1 + w1, delta=0.2)          # the second starts where the first ends
        self.assertGreater(y2, y1)
        size = re.search(r'<svg width="(\d+)" height="(\d+)"', page)
        self.assertLess(x2 + w2, float(size[1]))
        self.assertLess(y2, float(size[2]))
        self.assertIn("nothing recorded", web.page_index(self.db, {"branch": "b", "service": "other", "view": "details"}))

    def test_what_the_import_command_says(self):
        path = self.file("e.jsonl", ev(1, "app", "start"), ev(1, "app", "start", "r2"), ev(2, "app", "end"), ev(0, "tcp", "start"), "nonsense")
        said = []
        for _ in range(2):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                cli.main(["--db", self.db, "import", path])
            said.append(out.getvalue())
        self.assertIn("e.jsonl: 4 events, 0 claims, 0 duplicates ignored, 1 out of order, 1 rejected", said[0])   # equal times are in order
        self.assertIn("already imported (same sha256), skipped", said[1])

    def test_bad_lines_are_listed_in_the_report(self):
        a = self.analysis(ev(0, "app", "start"), ev(2, "app", "end"), {**ev(1, "app", "end"), "phase": "nonsense"})
        self.assertEqual(len(a.rejects), 1)
        self.assertIn("e.jsonl:3", report.render_text(a))
        self.every_view(a)

    def test_a_claim_that_cannot_be_checked_says_so(self):
        claim = {"kind": "claim", "ts": "2026-12-10T09:00:05Z", "branch": "b", "service": "s", "author": "x", "text": "it was slow"}
        a = self.analysis(ev(0, "app", "start"), ev(2, "app", "end"), claim, {**claim, "request_id": "r9", "asserted_phase": "app"})
        said = sorted(c.assessment for c in a.claims)
        self.assertIn("no timeline for r9", said[0])
        self.assertIn("names no phase", said[1])
        self.every_view(a)

    def test_leftover_copies_from_the_command_line_and_on_the_page(self):
        path = self.file("e.jsonl", ev(0, "app", "start"), ev(2, "app", "end"))
        for _ in range(2):
            ingest.add_files(self.conn, self.db, [(os.path.basename(path), path)], "b", "s")
        folder = saved.root(self.db)
        for name in os.listdir(folder):
            os.utime(os.path.join(folder, name), (1, 1))
        self.assertIn("Copies that no incident uses", savedui.page(self.conn, self.db, "t"))

        def run(*args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["--db", self.db, *args]), 0)
            return out.getvalue()
        self.assertIn("copies that no incident uses: 1 folder(s)", run("data"))
        self.assertIn("nothing was deleted", run("delete", "--leftovers"))
        self.assertEqual(len(os.listdir(folder)), 2)
        self.assertIn("deleted", run("delete", "--leftovers", "--yes"))
        self.assertEqual(len(os.listdir(folder)), 1)
        self.assertEqual(len(saved.incidents(self.conn, self.db)), 1)

    def test_files_with_the_same_name_in_a_zip_do_not_replace_each_other(self):
        path = os.path.join(self.tmp, "two.zip")
        with zipfile.ZipFile(path, "w") as z:
            for i, folder in enumerate(("a", "b")):
                z.writestr(f"{folder}/e.jsonl", "\n".join(json.dumps(ev(t, "app", e, rid=f"r{i}")) for t, e in ((0, "start"), (2, "end"))))
        ingest.add_files(self.conn, self.db, [(os.path.basename(path), path)], "b", "s")
        self.assertEqual({t.request_id for t in analyse(self.conn, "b", "s").requests}, {"r0", "r1"})


class Refusals(unittest.TestCase):
    """The viewer's own answers to requests it cannot serve."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        db, path = os.path.join(cls.tmp.name, "w.db"), os.path.join(cls.tmp.name, "e.jsonl")
        with open(path, "w") as fh:
            for day in ("10", "11"):
                for e in (ev(0, "app", "start", rid="r" + day), ev(2, "app", "end", rid="r" + day)):
                    fh.write(json.dumps({**e, "ts": e["ts"].replace("-10T", f"-{day}T")}) + "\n")
        conn = store.connect(db)
        importer.import_file(conn, path)
        conn.close()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(db, token="tok"))
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def ask(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=20)
        try:
            conn.request(method, path, body, headers or {})
            r = conn.getresponse()
            return r.status, r.read().decode()
        finally:
            conn.close()

    def upload(self, *fields):
        body = "".join(f'--B\r\nContent-Disposition: form-data; name="{n}"' + (f'; filename="{f}"' if f else "") + f"\r\n\r\n{v}\r\n"
                       for n, f, v in fields) + "--B--\r\n"
        return self.ask("POST", "/upload", body.encode(), {"Content-Type": "multipart/form-data; boundary=B"})

    def test_pages_and_reports(self):
        self.assertEqual(self.ask("GET", "/nothing")[0], 404)
        self.assertEqual(self.ask("GET", "/report.md")[0], 400)
        self.assertEqual(self.ask("GET", "/api/timeline?branch=b&service=s&since=yesterday")[0], 400)
        self.assertEqual(self.ask("POST", "/nothing", b"")[0], 404)
        code, page = self.ask("GET", "/?branch=b&service=s&since=yesterday")
        self.assertIn("Bad input:", page)

    def test_uploads(self):
        self.assertEqual(self.ask("POST", "/upload", None, {"Content-Length": "many"})[0], 411)
        code, page = self.ask("POST", "/upload", b"hello", {"Content-Type": "text/plain"})
        self.assertEqual(code, 400)
        self.assertIn("The upload could not be read", page)
        self.assertEqual(self.upload(("token", None, "wrong"))[0], 403)
        code, page = self.upload(("token", None, "tok"), ("branch", None, "b"), ("service", None, "s"))
        self.assertEqual(code, 400)
        self.assertIn("Choose at least one file", page)
        # the name of a file that is not understood comes back as text, never as part of the page
        code, page = self.upload(("token", None, "tok"), ("branch", None, "<i>b"), ("service", None, "s"), ("files", "<b>x.txt", "hello"))
        self.assertEqual(code, 200)
        self.assertNotIn("<b>x", page)
        self.assertNotIn("<i>b", page)

    def test_the_same_day_twice(self):
        page = self.ask("GET", "/compare")[1]
        day = html.unescape(re.search(r"<option value=['\"]([^>]*?)['\"][ >]", page)[1])
        page = self.ask("GET", "/compare?" + urllib.parse.urlencode({"good": day, "slow": day}))[1]
        self.assertIn("Choose two different days.", page)


class ConnectionWords(unittest.TestCase):
    """What the viewer says about the line itself, for every verdict and in both languages."""

    def words(self, **kw):
        servers = [Server(f"192.0.2.{i}", f"s{i}.test", False, trips=3, trip_min=200.0, trip_median=210.0) for i in range(5)]
        net = Network(best_trip=200.0, segments=1000, resent=50, **{"servers": servers, **kw})
        i18n.use("ar")
        try:
            arabic = netui.words(net)
        finally:
            i18n.use("en")
        english = netui.words(net)
        self.assertNotEqual(arabic[2], english[2])
        return " ".join([english[2], *english[3]])

    def test_weak(self):
        text = self.words(verdict="weak", problems=["trips", "loss", "swing"], router=("192.168.1.1", 2.0))
        for part in ("looks weak", "All 5 outside servers", "5.0% of the data was lost", "kept jumping", "(192.168.1.1) answered in 2"):
            self.assertIn(part, text)

    def test_the_others(self):
        self.assertIn("too little traffic", self.words(verdict="trips-fine"))
        self.assertNotIn("too little traffic", self.words(verdict="fine"))
        self.assertIn("on this computer", self.words(verdict="local"))
        self.assertIn("too few outside servers", self.words(verdict="few"))
        odd = [Server(f"192.0.2.{i}", None if i else "slow.test", False, segments=1000, resent=500) for i in range(5)]
        self.assertIn("only with: slow.test, 192.0.2.1, 192.0.2.2 +2.", self.words(verdict="server", servers=odd))


class Converters(unittest.TestCase):
    def test_every_way_to_say_when_it_started(self):
        """--started-at takes epoch seconds and a normal date, for both kinds that need it, in `convert` and in `add`."""
        probe = 'probe_success 1\nprobe_http_duration_seconds{phase="connect"} 0.5\n'
        line = json.dumps({"http_code": 200, "time_namelookup": 0.1, "time_connect": 0.2, "time_appconnect": 0, "time_pretransfer": 0.2,
                           "time_starttransfer": 1.5, "time_total": 1.6, "num_connects": 1, "url_effective": "http://h.test/", "conn_id": 0})
        with tempfile.TemporaryDirectory() as tmp:
            for kind, text in (("blackbox", probe), ("curl", line)):
                path = os.path.join(tmp, kind)
                with open(path, "w") as fh:
                    fh.write(text + "\n")
                found = set()
                for start in ("1765357200.25", "2025-12-10T09:00:00.25Z", "2025-12-10T11:00:00.250+02:00"):
                    out = path + ".jsonl"
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(cli.main(["convert", kind, path, "--branch", "b", "--service", "s", "--started-at", start, "--out", out]), 0)
                    with open(out) as fh:
                        found.add(json.loads(next(x for x in fh if not x.startswith("#")))["ts"])
                self.assertEqual(found, {"2025-12-10T09:00:00.250000Z"}, kind)
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(cli.main(["convert", kind, path, "--branch", "b", "--service", "s", "--started-at", "2025-12-10 09:00"]), 2)
                self.assertNotIn("InvalidOperation", err.getvalue())

    def test_k6_over_https(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "k6.json")
            with open(path, "w") as fh:
                for name, value in (("http_req_blocked", 50), ("http_req_connecting", 20), ("http_req_tls_handshaking", 30),
                                    ("http_req_sending", 1), ("http_req_waiting", 100), ("http_req_receiving", 5), ("http_req_duration", 106)):
                    fh.write(json.dumps({"type": "Point", "metric": name, "data": {
                        "time": "2026-12-10T09:00:01.000Z", "value": value, "tags": {"url": "https://h.test/", "status": "200", "method": "GET"}}}) + "\n")
            out = k6.convert(path, "b", "s")
        tls = [e for e in (out[0] if isinstance(out, tuple) else out) if e.get("phase") == "tls"]
        self.assertEqual([e["edge"] for e in tls], ["start", "end"])


class Http3Streams(unittest.TestCase):
    """Requests inside HTTP/3 whose packets are incomplete; rows as TShark gives them."""

    @staticmethod
    def one(*rows):
        """rows: (from the server?, streams as (id, offset, length, fin), stream that was reset)."""
        out = [{"frame.number": str(n), "udp.srcport": "443" if server else "5000", "nir.quic.streams": streams, "quic.rsts.stream_id": reset}
               for n, (server, streams, reset) in enumerate(rows, 1)]
        return pcap_streams.h3_exchanges(out, "443")

    def test_the_server_gives_up_on_one_request(self):
        x, = self.one((False, [(0, 0, 10, True)], None), (True, (), "0"), (False, (), "0"))
        self.assertEqual((x["start"], x["first"], x["end"], x["reset"]), (1, None, None, (2, "server")))

    def test_missing_parts_of_the_answer(self):
        x, = self.one((False, [(0, 0, 10, True)], None), (True, [(0, 50, 50, False)], None), (True, [(0, 100, 10, True)], None))
        self.assertEqual((x["first"], x["end"]), (2, 3))
        self.assertIn("missing", x["gap"])

    def test_a_stream_that_only_the_server_uses_is_no_request(self):
        self.assertEqual(self.one((True, [(0, 0, 10, True)], None), (False, [(2, 0, 10, False)], None)), [])


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class DividedPcapng(unittest.TestCase):
    """pcapng (what Wireshark saves) and IPv6, read in parts like the plain files in test_split."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    @staticmethod
    def block(kind, body, order="<"):
        body += b"\0" * (-len(body) % 4)
        size = struct.pack(order + "I", len(body) + 12)
        return struct.pack(order + "I", kind) + size + body + size

    def pcapng(self, frames, order="<", extra=b""):
        head = self.block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1), order) + \
            self.block(1, struct.pack(order + "HHI", 1, 0, 65535), order)
        body = b"".join(self.block(6, struct.pack(order + "IIIII", 0, int(t * 1e6) >> 32, int(t * 1e6) & 0xFFFFFFFF, len(f), len(f)) + f, order)
                        for t, f in frames)
        path = os.path.join(self.tmp, "t.pcapng")
        with open(path, "wb") as fh:
            fh.write(head + body + extra)
        return path

    @staticmethod
    def flows(six=False):
        frames = sorted((f for i in range(12) for f in g.http_flow(1000 + i * 0.05, sport=40000 + i, response=[
            (0.2, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")])[0]), key=lambda f: f[0])
        if not six:
            return frames
        out = []
        for t, f in frames:   # the same packets over IPv6
            ends = [b"\x20\x01\x0d\xb8" + b"\0" * 8 + a for a in (f[26:30], f[30:34])]
            out.append((t, f[:12] + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(f) - 34, f[23], 64) + ends[0] + ends[1] + f[34:]))
        return out

    def same(self, path):
        found = []
        for parts in (1, 5):
            real = pcap_split.split
            with mock.patch.object(pcap_split, "parts_needed", return_value=parts), \
                    mock.patch.object(pcap_split, "split", side_effect=real) as used:
                found.append(pcap.convert(path, "b", "s"))
        self.assertGreaterEqual(used.call_count, 1)
        self.assertEqual(found[0], found[1])
        self.assertGreaterEqual(len({e.get("request_id") for e in found[0][0]} - {None}), 1)
        return found[0]

    def test_both_byte_orders_and_ipv6(self):
        for order in "<>":
            for six in (False, True):
                with self.subTest(order=order, six=six):
                    self.same(self.pcapng(self.flows(six), order))

    def test_cut_short(self):
        path = self.pcapng(self.flows())
        with open(path, "rb") as fh:
            data = fh.read()
        for cut in (3, 30):
            with self.subTest(cut):
                with open(path, "wb") as fh:
                    fh.write(data[:-cut])
                self.assertTrue(self.same(path)[1]["warnings"])

    def test_damaged_or_unusual_files_are_not_divided(self):
        section = self.block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        for name, extra in (("size", struct.pack("<II", 6, 13) + b"\0" * 20), ("interface", self.block(6, struct.pack("<IIIII", 7, 0, 0, 0, 0))),
                            ("old block", self.block(3, b"\0" * 8)), ("second section", section)):
            with self.subTest(name), self.assertRaises(pcap_split.CannotSplit):
                pcap_split.split(self.pcapng(self.flows(), extra=extra), self.tmp, 3)

    def test_how_many_parts(self):
        path = self.pcapng(self.flows())
        packets = len(self.flows())
        self.assertEqual(pcap_split.parts_needed(path, part_packets=packets // 2), 2)


if __name__ == "__main__":
    unittest.main()
