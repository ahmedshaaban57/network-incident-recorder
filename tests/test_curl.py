import json
import os
import tempfile
import unittest

from helpers import HAVE_TSHARK, ROOT
from nir import importer, store
from nir.adapters import curl, pcap
from nir.adapters.common import write_jsonl
from nir.timeline import analyse, measure_phase, Evidence

LAB = os.path.join(ROOT, "fixtures", "lab-capture")


def _load(conn, tmp, name, events):
    p = os.path.join(tmp, name)
    with open(p, "w") as fh:
        write_jsonl(events, fh)
    importer.import_file(conn, p)


class CurlConverter(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = store.connect(os.path.join(self.tmp.name, "t.db"))

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def curl_all(self):
        for f in sorted(os.listdir(LAB)):
            if f.startswith("curl-") and f.endswith(".json") and not f.endswith(".meta.json"):
                ev, _ = curl.convert(os.path.join(LAB, f), "lab", "lab-web")
                _load(self.conn, self.tmp.name, f + ".jsonl", ev)

    def test_reused_connection_tcp_not_performed(self):
        self.curl_all()
        req = {t.request_id: t for t in analyse(self.conn, "lab", "lab-web").requests}
        self.assertEqual(req["lab-005"].phases["tcp"].status, "not performed")
        self.assertIn("num_connects=0", req["lab-005"].phases["tcp"].reason)
        self.assertEqual(req["lab-004"].phases["tcp"].status, "observed")
        for t in req.values():
            for p in t.phases.values():
                self.assertTrue(p.duration_ms is None or p.duration_ms >= 0)

    def test_curl_alone_locates_delays(self):
        self.curl_all()
        req = {t.request_id: t for t in analyse(self.conn, "lab", "lab-web").requests}
        self.assertEqual(req["lab-001"].delay_phase, "dns")
        self.assertEqual(req["lab-002"].delay_phase, "app")
        self.assertEqual(req["lab-003"].delay_phase, "dns")

    def test_missing_start_time_is_an_error(self):
        f = os.path.join(ROOT, "evidence", "lab", "curl-lab-001.json")  # no sidecar
        with self.assertRaises(ValueError):
            curl.convert(f, "b", "s")

    @unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
    def test_curl_and_pcap_agree_on_every_measured_phase(self):
        self.curl_all()
        ev, _ = pcap.convert(os.path.join(LAB, "capture.pcap"), "lab", "lab-web")
        _load(self.conn, self.tmp.name, "pcap.jsonl", ev)
        a = analyse(self.conn, "lab", "lab-web")
        compared = 0
        for t in a.requests:
            for p in t.phases.values():
                self.assertEqual(p.disagreement, "", f"{t.request_id} {p.phase}: {p.disagreement}")
                self.assertNotEqual(p.status, "ambiguous", f"{t.request_id} {p.phase}: {p.reason}")
                if p.status == "observed":
                    self.assertTrue(p.observer.startswith("pcap"))
                    compared += sum(o.status == "observed" for o in p.others)
        self.assertGreaterEqual(compared, 15)


def _e(i, phase, edge, us, obs):
    return Evidence(row_id=i, ts="", ts_us=us, phase=phase, edge=edge, request_id="r", conn_id=None,
                    host=None, detail="d", path="x", line=i, raw="", out_of_order=False, observer=obs)


class MultiSource(unittest.TestCase):
    def test_disagreement_flagged(self):
        evs = [_e(1, "app", "start", 0, "pcap:x"), _e(2, "app", "end", 100_000, "pcap:x"),
               _e(3, "app", "start", 0, "curl"), _e(4, "app", "end", 150_000, "curl")]
        r = measure_phase("app", evs, 1000)
        self.assertEqual((r.status, r.duration_ms, r.observer), ("observed", 100.0, "pcap:x"))
        self.assertIn("disagree", r.disagreement)

    def test_small_difference_agrees(self):
        evs = [_e(1, "dns", "start", 0, "pcap:x"), _e(2, "dns", "end", 801_000, "pcap:x"),
               _e(3, "dns", "start", 0, "curl"), _e(4, "dns", "end", 801_700, "curl")]
        self.assertEqual(measure_phase("dns", evs, 100).disagreement, "")

    def test_observed_vs_skipped_is_ambiguous(self):
        evs = [_e(1, "tcp", "start", 0, "pcap:x"), _e(2, "tcp", "end", 50, "pcap:x"),
               _e(3, "tcp", "skipped", 0, "curl")]
        r = measure_phase("tcp", evs, 100)
        self.assertEqual(r.status, "ambiguous")
        self.assertIn("contradict", r.reason)

    def test_unknown_in_one_source_filled_by_other(self):
        evs = [_e(1, "dns", "end", 10, "pcap:x"),
               _e(3, "dns", "start", 0, "curl"), _e(4, "dns", "end", 900_000, "curl")]
        r = measure_phase("dns", evs, 100)
        self.assertEqual((r.status, r.observer), ("observed", "curl"))
        self.assertEqual(r.others[0].status, "unknown")

    def test_optional_phase_without_evidence_not_recorded(self):
        self.assertEqual(measure_phase("tls", [], 100).status, "not recorded")
        self.assertEqual(measure_phase("dns", [], 100).status, "unknown")
