"""The wait for the server, divided into network travel and the server's own work (schema 1.9)."""
import json
import os
import tempfile
import unittest

from helpers import HAVE_TSHARK, ROOT
from nir import importer, report, schema, store, timeline, ui, waiting
from nir.adapters import curl, har, pcap
from nir.adapters.common import write_jsonl
from pcapgen import ACK, CLIENT, REQ, SERVER, http_flow, tcp, write_pcap

ANSWER = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def splits(events) -> dict:
    """request id -> waiting.Split, through the real import."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "e.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            write_jsonl(events, fh, [])
        conn = store.connect(os.path.join(tmp, "e.db"))
        try:
            res = importer.import_file(conn, path)
            assert not res.rejects, res.reject_messages
            return {t.request_id: t.phases["app"].split for t in timeline.analyse(conn, "b", "s").requests}
        finally:
            conn.close()


def app(trip=None, total=500, observer="x", rid="r"):
    base = {"branch": "b", "service": "s", "phase": "app", "request_id": rid, "observer": observer}
    return [dict(base, ts="2026-12-10T09:00:00.000Z", edge="start", **({"trip": trip} if trip else {})),
            dict(base, ts=f"2026-12-10T09:00:{total / 1000:06.3f}Z", edge="end")]


def one(trip=None, total=500):
    return splits(app(trip, total))["r"]


class Rules(unittest.TestCase):
    def test_the_rest_after_one_trip_is_the_servers(self):
        s = one({"ms": 50, "from": "f"})
        self.assertEqual((s.status, s.verdict, s.travel_ms, s.server_ms, s.server_min_ms), ("estimate", "server", 50, 450, 450))
        self.assertIn("(estimate)", waiting.headline(s))

    def test_a_far_server_is_not_a_slow_one(self):
        s = one({"ms": 490, "from": "f"})
        self.assertEqual((s.verdict, s.close), ("travel", True))
        self.assertIn("less than 49 ms was left", waiting.headline(s))

    def test_a_late_receipt_gives_a_range_and_no_quick_verdict(self):
        s = one({"ms": 50, "from": "f", "ack_ms": 300})
        self.assertEqual((s.travel_ms, s.travel_max_ms, s.server_min_ms, s.server_ms, s.verdict), (50, 300, 200, 450, "both"))
        self.assertIn("about 50 to 300 ms", waiting.headline(s))
        self.assertEqual(one({"ms": 50, "from": "f", "ack_ms": 90}).verdict, "server")

    def test_a_quick_receipt_corrects_a_slow_first_trip(self):
        self.assertEqual(one({"ms": 200, "from": "f", "ack_ms": 40}).travel_ms, 40)

    def test_no_number_without_evidence(self):
        self.assertEqual(one().reason_key, "not_recorded")
        self.assertEqual(one({"ms": 900, "from": "f"}).reason_key, "trip_longer")
        for key in schema.TRIP_UNKNOWN:
            s = one({"unknown": key})
            self.assertEqual((s.status, s.travel_ms, s.reason_key), ("unknown", None, key))
            self.assertIn("cannot be separated", waiting.headline(s))
        self.assertEqual(one({"ms": 0.1, "from": "f"}, total=1).status, "short")

    def test_a_server_that_timed_itself_is_measured(self):
        s = splits(app({"ms": 50, "from": "f"}, 500, "otel:web") + app(None, 420, "otel-server:web"))["r"]
        self.assertEqual((s.status, s.server_ms, s.travel_ms), ("measured", 420, 80))
        self.assertNotIn("estimate", waiting.headline(s))
        self.assertEqual(splits(app(None, 420, "otel-server:web"))["r"].status, "server only")
        self.assertEqual(splits(app(None, 500, "otel:web") + app(None, 600, "otel-server:web"))["r"].reason_key, "server_longer")

    def test_schema_refuses_a_malformed_trip(self):
        start = app()[0]
        for trip in ("50", {}, {"ms": -1, "from": "f"}, {"ms": 5}, {"unknown": "whatever"}, {"unknown": "resent", "ms": 1},
                     {"ms": 5, "from": "f", "more": 1}, {"ms": True, "from": "f"}):
            with self.subTest(trip), self.assertRaises(schema.SchemaError):
                schema.normalise_event(dict(start, trip=trip))
        with self.assertRaises(schema.SchemaError):
            schema.normalise_event(dict(app()[1], trip={"ms": 5, "from": "f"}))


class SameFileAgain(unittest.TestCase):
    """A recording added with an older version gets the new field when it is added again."""

    def test_only_a_missing_optional_field_is_filled_in(self):
        old = [dict(e, event_id=f"e{i}") for i, e in enumerate(app())]
        new = [dict(old[0], trip={"ms": 50, "from": "f"}), old[1]]
        changed = [dict(old[0], trip={"ms": 70, "from": "f"}), dict(old[1], ts="2026-12-10T09:00:09.000Z", gap="g")]
        with tempfile.TemporaryDirectory() as tmp:
            conn = store.connect(os.path.join(tmp, "e.db"))
            results = []
            for i, events in enumerate((old, new, changed)):
                path = os.path.join(tmp, f"{i}.jsonl")
                with open(path, "w", encoding="utf-8") as fh:
                    write_jsonl(events, fh, [])
                results.append(importer.import_file(conn, path))
            s = timeline.analyse(conn, "b", "s").requests[0].phases["app"].split
            conn.close()
        self.assertEqual([(r.events, r.updated, r.duplicates) for r in results], [(2, 0, 0), (0, 1, 1), (0, 0, 2)])
        self.assertEqual((s.travel_ms, s.total_ms), (50, 500))


class Programs(unittest.TestCase):
    def curl(self, *transfers):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c.json")
            with open(path, "w") as fh:
                fh.write("\n".join(json.dumps(t) for t in transfers))
            events, _ = curl.convert(path, "b", "s", "1765357200", [f"c{i}" for i in range(len(transfers))])
        return splits(events)

    T = {"url_effective": "http://h.test/", "scheme": "HTTP", "num_connects": 1, "conn_id": 0, "http_version": "1.1", "time_namelookup": 0.01,
         "time_connect": 0.07, "time_pretransfer": 0.07, "time_starttransfer": 0.57, "time_total": 0.6}

    def test_curl(self):
        again = dict(self.T, num_connects=0, time_namelookup=0, time_connect=0, time_pretransfer=0, time_starttransfer=0.1, time_total=0.1)
        s = self.curl(self.T, again, dict(again, conn_id=7))
        self.assertAlmostEqual(s["c0"].travel_ms, 60)
        self.assertAlmostEqual(s["c1"].travel_ms, 60)     # the same connection
        self.assertEqual(s["c2"].reason_key, "reused")

    def test_curl_connects_that_are_not_one_trip(self):
        self.assertEqual(self.curl(dict(self.T, time_connect=1.08, time_pretransfer=1.08, time_starttransfer=3, time_total=3))["c0"].reason_key, "slow_setup")
        self.assertEqual(self.curl(dict(self.T, http_version="3"))["c0"].reason_key, "mixed")
        self.assertEqual(self.curl(dict(self.T, proxy_used=1))["c0"].reason_key, "proxy")

    def test_browser_har(self):
        lab = os.path.join(ROOT, "evidence", "lab-browser-h2-h3")
        got = list(splits(har.convert(os.path.join(lab, "firefox-far.har"), "b", "s")[0]).values())
        self.assertEqual([(round(s.travel_ms), round(s.server_ms)) for s in got[1:4]], [(61, 612), (61, 9), (61, 63)])   # server: 600, 0, 50 ms
        got = splits(har.convert(os.path.join(lab, "chromium-h3.har"), "b", "s")[0]).values()
        self.assertLessEqual({s.reason_key for s in got}, {"mixed", "reused"})   # HTTP/3 has no connect time of its own


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class Captures(unittest.TestCase):
    def pcap(self, frames):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.pcap")
            write_pcap(path, sorted(frames, key=lambda f: f[0]))
            events, _ = pcap.convert(path, "b", "s")
        return events, splits(events)["r1"]

    def receipt(self, at, sport=40000):
        return at, tcp(SERVER, CLIENT, 80, sport, 501, 101 + len(REQ), ACK)

    def test_known_trip_and_receipt(self):
        flow, _, _ = http_flow(100.0, response=[(0.5, ANSWER)])      # the trip is 10 ms, the request leaves at 100.03
        events, s = self.pcap(flow)
        self.assertEqual((s.status, round(s.travel_ms), round(s.server_ms)), ("estimate", 10, 490))
        with_receipt, s = self.pcap(flow + [self.receipt(100.13)])
        self.assertEqual((round(s.travel_ms), round(s.travel_max_ms)), (10, 100))
        strip = lambda evs: [{k: v for k, v in e.items() if k not in ("trip", "event_id", "detail")} for e in evs]  # noqa: E731
        self.assertEqual(strip(events), strip(with_receipt))   # the receipt changes nothing else

    def test_recorded_away_from_the_client(self):
        flow, _, _ = http_flow(100.0, response=[(0.5, ANSWER)])
        self.assertAlmostEqual(next(e["trip"] for e in self.pcap(flow)[0] if e.get("trip"))["client_leg_ms"], 10, delta=0.1)

    def test_lost_packets_and_a_late_start(self):
        flow, _, _ = http_flow(100.0, syn_twice=True, response=[(0.5, ANSWER)])
        self.assertEqual(self.pcap(flow)[1].reason_key, "setup_resent")
        flow, _, _ = http_flow(100.0, response=[(0.5, ANSWER)])
        self.assertEqual(self.pcap(flow[2:])[1].reason_key, "no_setup")
        self.assertEqual(self.pcap(flow + [(100.33, flow[3][1])])[1].reason_key, "resent")

    def test_real_http2_and_http3(self):
        for folder, name, want in (("lab-browser-h2-h3", "firefox-far", [(60, 613), (60, 9), (60, 64)]),
                                   ("lab-h2-h3", "h3", None)):
            stem = os.path.join(ROOT, "evidence", folder, name)
            got = splits(pcap.convert(stem + ".pcap", "b", "s", keylog=stem + "-keylog.txt")[0])
            if want:
                rows = [s for r, s in got.items() if s][1:4]
                for s, (travel, server) in zip(rows, want):
                    self.assertAlmostEqual(s.travel_ms, travel, delta=1)
                    self.assertAlmostEqual(s.server_ms, server, delta=1)
            else:   # a 50 ms trip was added; the server waited 800, 600 and 50 ms
                for rid, server in (("h3-002", 800), ("h3-004", 600), ("h3-004-3", 50)):
                    self.assertAlmostEqual(got[rid].server_ms, server, delta=6)


class Shown(unittest.TestCase):
    def test_pages_and_reports_carry_the_split(self):
        fix = os.path.join(ROOT, "fixtures", "incident-2026-12-10")
        with tempfile.TemporaryDirectory() as tmp:
            conn = store.connect(os.path.join(tmp, "e.db"))
            for f in ("client_trace.jsonl", "proxy.jsonl"):
                importer.import_file(conn, os.path.join(fix, f))
            a = timeline.analyse(conn, "branch-north", "payments-api")
            conn.close()
        t = next(t for t in a.requests if t.request_id == "req-002")
        text = "about 31 ms was network travel and about 3,169 ms was left"
        for out in (ui.journey(t, 0, True), report.render_text(a), report.render_markdown(a)):
            self.assertIn(text, out)
        doc = next(r for r in json.loads(report.render_json(a))["requests"] if r["request_id"] == "req-002")
        self.assertEqual((doc["phases"]["app"]["split"]["status"], doc["phases"]["app"]["split"]["travel_ms"]), ("estimate", 31))


if __name__ == "__main__":
    unittest.main()
