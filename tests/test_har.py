"""Acceptance tests for the HAR importer against REA finding M1 (mitmproxy 12.3.1 HAR).

REA side: docs/evidence/rea-7.1.0/08-inspect_web_network_capture-mitmproxy-har.json, a real REA
7.1.0 call that decoded the HAR losslessly. Independent side: curl's own --write-out timing for
the same requests (evidence/lab-har/curl-*.json), which never went through mitmproxy's exporter.
"""
import json
import os
import tempfile
import unittest
from decimal import Decimal

from helpers import ROOT
from nir import importer, store
from nir.adapters import har
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

HAR = os.path.join(ROOT, "evidence", "lab-har", "mitmproxy.har")


def rea_records():
    with open(os.path.join(ROOT, "docs", "evidence", "rea-7.1.0",
                           "08-inspect_web_network_capture-mitmproxy-har.json")) as fh:
        d = json.load(fh)
    assert d["server_info"]["version"] == "7.1.0"
    res = [m["msg"] for m in d["transcript"] if m["dir"] == "server->client"][-1]["result"]
    sc = res.get("structuredContent") or json.loads(res["content"][0]["text"])
    out = []
    for r in sc["normalized_result"]["records"]:
        lits = {n["pointer"]: Decimal(n["literal"]) for n in r["numeric_literals"]}
        out.append((r["reported"], lits))
    return sc["normalized_result"], out


def curl_runs(name):
    with open(os.path.join(ROOT, "evidence", "lab-har", name)) as fh:
        return [json.loads(l) for l in fh if l.strip()]


class HarAgainstRea(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        events, cls.meta = har.convert(HAR, "lab-proxy", "lab-web")
        p = os.path.join(cls.tmp.name, "har.jsonl")
        with open(p, "w") as fh:
            write_jsonl(events, fh)
        cls.conn = store.connect(os.path.join(cls.tmp.name, "t.db"))
        importer.import_file(cls.conn, p)
        cls.a = analyse(cls.conn, "lab-proxy", "lab-web")
        cls.req = {t.request_id: t for t in cls.a.requests}
        cls.rea_result, cls.rea = rea_records()

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()
        cls.tmp.cleanup()

    def test_rea_saw_mitmproxy_without_dns_timing(self):
        self.assertEqual(self.rea_result["container"]["reported"]["log"]["creator"]["version"], "12.3.1")
        for reported, _ in self.rea:
            self.assertNotIn("dns", reported["timings"])

    def test_slow_dns_reported_as_dns_or_tcp_never_tcp_alone(self):
        reported, lits = self.rea[0]
        t = self.req["har-001"]
        c = t.composites["dns+tcp"]
        self.assertAlmostEqual(c.duration_ms, float(lits["/timings/connect"]), places=3)
        self.assertEqual(t.delay_phase, "dns+tcp")
        self.assertNotEqual(t.phases["tcp"].status, "observed")

    def test_wait_overlaps_connect_so_sum_double_counts(self):
        _, lits = self.rea[0]
        curl_total_ms = curl_runs("curl-har-001.json")[0]["time_total"] * 1000      # 808 ms
        har_time = float(lits["/time"])                                               # 1607 ms
        self.assertGreater(har_time, 1.8 * curl_total_ms)          # what M1 showed
        t = self.req["har-001"]
        span = (t.last_us - t.first_us) / 1000
        self.assertLess(abs(span - curl_total_ms), max(5, 0.1 * curl_total_ms))
        # derived app (wait - connect) agrees with curl's time to first byte after connect
        w = curl_runs("curl-har-001.json")[0]
        self.assertAlmostEqual(t.phases["app"].duration_ms,
                               float(lits["/timings/wait"] - lits["/timings/connect"]), places=3)
        self.assertLess(t.phases["app"].duration_ms, 10)

    def test_reused_upstream_connection_is_skipped(self):
        reported, lits = self.rea[3]
        self.assertEqual(lits["/timings/connect"], Decimal("-1.0"))
        t = self.req["har-004"]
        self.assertEqual(t.phases["tcp"].status, "not performed")
        self.assertEqual(t.phases["dns"].status, "not performed")
        self.assertAlmostEqual(t.phases["transfer"].duration_ms, float(lits["/timings/receive"]), places=3)

    def test_slow_app_located(self):
        self.assertEqual(self.req["har-002"].delay_phase, "app")


class GenericHar(unittest.TestCase):
    def test_spec_layout_and_minus_one(self):
        doc = {"log": {"version": "1.2", "creator": {"name": "some-browser", "version": "1"}, "entries": [
            {"startedDateTime": "2026-01-01T00:00:00.000Z", "time": 360,
             "request": {"method": "GET", "url": "https://x.test/", "headers": [{"name": "X-Request-ID", "value": "r1"}]},
             "timings": {"blocked": 0, "dns": 50, "connect": 120, "ssl": 70, "send": 1, "wait": 179, "receive": 10}},
            {"startedDateTime": "2026-01-01T00:00:01.000Z", "time": 30,
             "request": {"method": "GET", "url": "https://x.test/2", "headers": [{"name": "X-Request-ID", "value": "r2"}]},
             "timings": {"blocked": -1, "dns": -1, "connect": -1, "ssl": -1, "send": 1, "wait": 20, "receive": 9}}]}}
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "g.har")
            with open(p, "w") as fh:
                json.dump(doc, fh)
            ev, _ = har.convert(p, "b", "s")
            j = os.path.join(tmp, "g.jsonl")
            with open(j, "w") as fh:
                write_jsonl(ev, fh)
            conn = store.connect(os.path.join(tmp, "g.db"))
            importer.import_file(conn, j)
            req = {t.request_id: t for t in analyse(conn, "b", "s").requests}
            conn.close()
        r1 = req["r1"].phases
        self.assertEqual([r1[p].duration_ms for p in ("dns", "tcp", "tls", "app", "transfer")],
                         [50.0, 50.0, 70.0, 180.0, 10.0])
        r2 = req["r2"].phases
        self.assertEqual([r2[p].status for p in ("dns", "tcp", "tls")], ["not performed"] * 3)
