"""Regression tests from the upstream comparison (k6 v2.4.0, blackbox_exporter 0.30.0, curl 8.5.0).

Upstream behaviour comes from recorded REA evidence: the run captured under REA
capture_process_scenario (09) and REA's TShark view of the capture (10). Our numbers come from
importing the same recorded files with nir. The tools' own clocks are the independent check.
"""
import json
import os
import re
import tempfile
import unittest

from helpers import HAVE_TSHARK, ROOT, rea_packets
from nir import importer, store
from nir.adapters import blackbox, k6, pcap
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

CMP = os.path.join(ROOT, "evidence", "compare")


def rea_k6_lines():
    with open(os.path.join(ROOT, "docs", "evidence", "rea-7.1.0", "09-capture_process_scenario-upstream-compare.json")) as fh:
        d = json.load(fh)
    res = [m["msg"] for m in d["transcript"] if m["dir"] == "server->client"][-1]["result"]
    sc = res.get("structuredContent") or json.loads(res["content"][0]["text"])
    lines = sc["normalized_result"]["rendered_frames"][-1]["lines"]
    return {json.loads(l)["request_id"]: json.loads(l)["timings"] for l in lines if l.startswith('{"request_id":"k6-')}


def load(conn, tmp, name, evs):
    p = os.path.join(tmp, name)
    with open(p, "w") as fh:
        write_jsonl(evs, fh)
    importer.import_file(conn, p)


class K6Shortcoming(unittest.TestCase):
    """k6 puts DNS time in `blocked` and leaves `looking_up` at 0; nir must not lose it."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.conn = store.connect(os.path.join(cls.tmp.name, "k.db"))
        load(cls.conn, cls.tmp.name, "k6.jsonl", k6.convert(os.path.join(CMP, "k6-out.json"), "c", "s")[0])
        cls.req = {t.request_id: t for t in analyse(cls.conn, "c", "s").requests}

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()
        cls.tmp.cleanup()

    def test_rea_observed_k6_hiding_dns(self):
        t = rea_k6_lines()["k6-001"]
        self.assertEqual(t["looking_up"], 0)
        self.assertGreater(t["blocked"], 790)
        self.assertLess(t["duration"], 10)           # what a k6 user sees as request time

    def test_k6_alone_still_locates_the_delay_before_connect(self):
        t = self.req["k6-001"]
        self.assertEqual(t.delay_phase, "dns+wait")
        self.assertIn("DNS resolution or waiting", t.finding)
        self.assertGreater(t.composites["dns+wait"].duration_ms, 790)
        self.assertEqual(self.req["k6-003"].delay_phase, "dns+wait")
        self.assertEqual(self.req["k6-002"].delay_phase, "app")

    def test_reused_connection_skipped_not_zero(self):
        t = self.req["k6-005"]
        self.assertEqual(t.phases["tcp"].status, "not performed")
        self.assertGreater(t.phases["transfer"].duration_ms, 30)

    def test_start_reconstruction_matches_k6_clock(self):
        # the scenario logged Date.now() before each request; our start = point time - phases
        with open(os.path.join(CMP, "k6-timings.jsonl"), encoding="utf-8") as fh:
            starts = {json.loads(l)["request_id"]: json.loads(l)["started_ms"] for l in fh}
        for rid, t in self.req.items():
            self.assertLess(abs(t.first_us / 1000 - starts[rid]), 5, rid)


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class GoDnsRetry(unittest.TestCase):
    """TShark's dns.time misses Go-style retries (new transaction id); nir must chain them."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.conn = store.connect(os.path.join(cls.tmp.name, "g.db"))
        load(cls.conn, cls.tmp.name, "pcap.jsonl", pcap.convert(os.path.join(CMP, "compare.pcap"), "c", "s")[0])
        load(cls.conn, cls.tmp.name, "k6.jsonl", k6.convert(os.path.join(CMP, "k6-out.json"), "c", "s")[0])
        load(cls.conn, cls.tmp.name, "bbe.jsonl", blackbox.convert(os.path.join(CMP, "bbe-003.prom"), "c", "s")[0])
        cls.a = analyse(cls.conn, "c", "s")
        cls.req = {t.request_id: t for t in cls.a.requests}
        cls.rea = rea_packets("10-inspect_packet_capture-compare-dns.json")

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()
        cls.tmp.cleanup()

    def rea_answer(self, host):
        return [p for p in self.rea if p.get("dns.qry.name") == host and p.get("dns.qry.type") == "1"]

    def test_rea_shows_tshark_under_reports(self):
        for host in ("drop-first-k6.lab.test", "drop-first-bbe.lab.test"):
            pk = self.rea_answer(host)
            queries = [p for p in pk if p.get("dns.flags.response") == "False"]
            answers = [p for p in pk if p.get("dns.time")]
            self.assertEqual(len(queries), 2, host)
            self.assertFalse(any(p.get("dns.retransmission") for p in queries), host)
            self.assertLess(float(answers[0]["dns.time"]), 0.005, host)

    def test_nir_measures_from_first_attempt_and_agrees_with_tools(self):
        k = self.req["k6-003"]
        self.assertGreater(k.phases["dns"].duration_ms, 990)
        self.assertEqual(k.phases["dns"].observer, "pcap:compare.pcap")
        c = k.composites["dns+wait"]                       # k6's own clock
        self.assertEqual(c.disagreement, "", c.reason)
        self.assertIn("agrees", c.reason)
        bb = next(t for t in self.a.requests if any(e.host == "drop-first-bbe.lab.test" and
                                                    e.observer.startswith("pcap") for e in t.events))
        with open(os.path.join(CMP, "bbe-003.prom"), encoding="utf-8") as fh:
            prom = fh.read()
        resolve_ms = float(re.search(r'phase="resolve"\} (\S+)', prom).group(1)) * 1000
        self.assertLess(abs(bb.phases["dns"].duration_ms - resolve_ms), 5)
        self.assertEqual(self.req["bbe-003"].phases["dns"].status, "observed")

    def test_k6_with_pcap_attributes_delay_to_dns(self):
        self.assertEqual(self.req["k6-001"].delay_phase, "dns")
        self.assertEqual(self.req["k6-003"].delay_phase, "dns")
