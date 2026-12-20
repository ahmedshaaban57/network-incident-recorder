"""Acceptance tests that check our pcap importer against the REA findings.

The REA side comes from the recorded MCP transcripts in docs/evidence/rea-7.1.0 (real calls to
rea-agents 7.1.0, which ran TShark under its own sandbox). Our side runs our own converter
(nir.adapters.pcap, its own tshark invocation and pairing logic) on the same capture file.
"""
import os
import tempfile
import unittest
from decimal import Decimal

from helpers import HAVE_TSHARK, ROOT, by_frame, rea_packets
from nir import importer, store
from nir.adapters import pcap
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

CAPTURE = os.path.join(ROOT, "evidence", "lab", "capture.pcap")


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed: pcap acceptance tests need TShark 4.x")
class PcapAgainstRea(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        events, cls.meta = pcap.convert(CAPTURE, "lab", "lab-web")
        path = os.path.join(cls.tmp.name, "pcap.jsonl")
        with open(path, "w") as fh:
            write_jsonl(events, fh)
        cls.conn = store.connect(os.path.join(cls.tmp.name, "t.db"))
        importer.import_file(cls.conn, path)
        cls.a = analyse(cls.conn, "lab", "lab-web")
        cls.req = {t.request_id: t for t in cls.a.requests}

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()
        cls.tmp.cleanup()

    def test_same_artifact_as_rea(self):
        self.assertEqual(self.meta["sha256"],
                         "c248e6fe3a18839d19074a68fb00ee7d2e5dbac94852b1eccbbdafa0b33c855e")

    # Finding T1
    def test_dns_retransmission_measured_from_first_query_agrees_with_rea(self):
        rea = by_frame(rea_packets("05-inspect_packet_capture-dns.json"))
        self.assertEqual(rea[30]["dns.retransmission"], "True")
        self.assertEqual(rea[30]["dns.retransmit_request_in"], "29")
        self.assertEqual(rea[31]["dns.response_to"], "29")
        rea_ms = float(Decimal(rea[31]["dns.time"]) * 1000)            # 1001.870
        dns = self.req["lab-003"].phases["dns"]
        self.assertEqual(dns.status, "observed")
        self.assertAlmostEqual(dns.duration_ms, rea_ms, places=3)
        self.assertIn("frame 29", dns.start.detail)
        # the retransmission is kept as a duplicate, not a second start
        self.assertTrue(any("retransmission of query frame 29" in (d["detail"] or "")
                            for d in self.a.duplicates))

    # Finding C1
    def test_reused_connection_has_no_tcp_phase_agrees_with_rea(self):
        rea = rea_packets("06-inspect_packet_capture-tcp-http.json")
        stream3 = [p for p in rea if p.get("tcp.stream") == "3"]
        syns = [p for p in stream3 if p.get("tcp.flags.syn") == "True"]
        requests = [p for p in stream3 if p.get("http.request.uri")]
        self.assertEqual((len(syns), len(requests)), (1, 2))
        first, second = self.req["capture.pcap:tcp3#1"], self.req["capture.pcap:tcp3#2"]
        self.assertEqual(first.phases["tcp"].status, "observed")
        self.assertEqual(second.phases["tcp"].status, "not performed")
        self.assertIn("connection reused", second.phases["tcp"].reason)
        self.assertEqual(second.phases["dns"].status, "not performed")

    # Finding C2
    def test_conflicting_request_id_headers_reported(self):
        rea = by_frame(rea_packets("06-inspect_packet_capture-tcp-http.json"))
        for f in (49, 55):
            ids = [l for l in rea[f]["http.request.line"] if l.startswith("X-Request-ID")]
            self.assertEqual(len(ids), 2)
        self.assertNotIn("lab-004", self.req)
        self.assertNotIn("lab-005", self.req)
        notes = {e.correlation for e in self.req["capture.pcap:tcp3#2"].events}
        self.assertTrue(any("ambiguous (lab-004, lab-005)" in (n or "") for n in notes))

    # Findings T2 / C3
    def test_app_is_time_to_first_byte_and_transfer_is_separate(self):
        rea = by_frame(rea_packets("07-inspect_packet_capture-reuse-segments.json"))
        http = by_frame(rea_packets("06-inspect_packet_capture-tcp-http.json"))
        t = lambda f: Decimal(rea[f]["frame.time_epoch"])
        ttfb_ms = float((t(57) - t(55)) * 1000)
        transfer_ms = float((t(59) - t(57)) * 1000)
        second = self.req["capture.pcap:tcp3#2"]
        self.assertAlmostEqual(second.phases["app"].duration_ms, ttfb_ms, places=3)
        self.assertAlmostEqual(second.phases["transfer"].duration_ms, transfer_ms, places=3)
        # TShark's http.time spans both of our phases
        self.assertAlmostEqual(float(Decimal(http[59]["http.time"]) * 1000),
                               ttfb_ms + transfer_ms, places=3)
        self.assertGreater(transfer_ms, 30)  # the ~43 ms gap REA showed

    def test_slow_dns_and_slow_app_located(self):
        self.assertEqual(self.req["lab-001"].delay_phase, "dns")
        self.assertEqual(self.req["lab-002"].delay_phase, "app")
        self.assertEqual(self.req["lab-003"].delay_phase, "dns")
        self.assertTrue(self.req["lab-001"].phases["dns"].inferred)
        self.assertEqual(self.req["lab-001"].phases["tls"].status, "not performed")

    def test_evidence_points_at_frames(self):
        for t in self.a.requests:
            for e in t.events:
                self.assertRegex(e.detail or "", r"frame \d+|connection reused|cleartext")
