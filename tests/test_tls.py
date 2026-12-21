"""TLS handshake timing from pcaps: curl 8.5.0 (OpenSSL 3.0.13) over HTTPS, TLS 1.3 and 1.2.

REA side (real REA 7.1.0 calls, docs/evidence/rea-7.1.0/):
  24 capture_process_scenario ran lab/run_tls_capture.sh (exit 0) and recorded evidence/lab-tls/.
  25 inspect_packet_capture: REA's TShark view of every TLS record and SYN in tls.pcap (encrypted;
     REA has no key-log input, so it sees what an on-call engineer sees without keys).
  26 inspect_packet_capture: the DNS transactions in tls.pcap.
Independent side: nir's own pcap converter, with and without the lab's TLS key log, and curl's
--write-out timers for the same transfers.
"""
import json
import os
import tempfile
import unittest
from contextlib import closing

from helpers import HAVE_TSHARK, ROOT, by_frame, rea_packets
from nir import importer, store
from nir.adapters import curl, pcap
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

LAB = os.path.join(ROOT, "evidence", "lab-tls")
PCAP = os.path.join(LAB, "tls.pcap")
KEYS = os.path.join(LAB, "tls-keylog.txt")


def analyse_batches(tmp, batches, service="tls"):
    with closing(store.connect(os.path.join(tmp, "t.db"))) as conn:
        for i, evs in enumerate(batches):
            p = os.path.join(tmp, f"b{i}.jsonl")
            with open(p, "w", encoding="utf-8") as fh:
                write_jsonl(evs, fh)
            importer.import_file(conn, p)
        return {t.request_id: t for t in analyse(conn, "lab", service).requests}


def curl_events():
    out = []
    for name in ("tls-001", "tls-002", "tls-003", "tls-004-005"):
        with open(os.path.join(LAB, f"curl-{name}.meta.json"), encoding="utf-8") as fh:
            meta = json.load(fh)
        evs, _ = curl.convert(os.path.join(LAB, f"curl-{name}.json"), "lab", "tls",
                              meta["started_at"], meta["request_ids"])
        out += evs
    return out


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class TlsWithKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events, cls.meta = pcap.convert(PCAP, "lab", "tls", keylog=KEYS)
        cls.rea = by_frame(rea_packets("25-inspect_packet_capture-tls-handshake.json"))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def ev(self, rid, phase, edge):
        return [e for e in self.events if e.get("request_id") == rid and e["phase"] == phase
                and e["edge"] == edge]

    def frame(self, e):
        return int(e["detail"].split()[1])

    def test_handshake_edges_are_the_frames_rea_shows(self):
        # REA call 25: ClientHello = handshake type 1; the client's ChangeCipherSpec (content type
        # 20) after ServerHello ends a TLS 1.3 handshake, the server's ends a full TLS 1.2 one.
        for rid, ch, done, side in (("tls-001", 6, 10, "client"), ("tls-002", 25, 29, "client"),
                                    ("tls-003", 46, 51, "server"), ("tls-004", 68, 72, "client")):
            s, = self.ev(rid, "tls", "start")
            e, = self.ev(rid, "tls", "end")
            self.assertEqual(self.frame(s), ch)
            self.assertEqual(self.frame(e), done)
            self.assertIn(side, e["detail"])
            self.assertIn("1", str(self.rea[ch]["tls.handshake.type"]))
            self.assertIn("20", str(self.rea[done]["tls.record.content_type"]))

    def test_tls13_vs_tls12_detected(self):
        self.assertIn("TLS 1.3", self.ev("tls-001", "tls", "end")[0]["detail"])
        self.assertIn("TLS 1.2", self.ev("tls-003", "tls", "end")[0]["detail"])

    def test_reused_connection_skips_tls(self):
        e, = self.ev("tls-005", "tls", "skipped")
        self.assertIn("reused", e["detail"])
        self.assertFalse(self.ev("tls-005", "tls", "start"))

    def test_session_ticket_is_not_the_first_response_byte(self):
        # Finding L1. REA call 25: server records right after the request (frames 74 and 76,
        # 282 bytes each, opaque type 23) precede the response; decrypted they are TLS 1.3
        # NewSessionTicket messages. Before the fix, TTFB for tls-004 was 0.01 ms (frame 74).
        e, = self.ev("tls-004", "app", "end")
        self.assertEqual(self.frame(e), 78)
        self.assertEqual(self.rea[74]["tls.record.length"], "282")
        e, = self.ev("tls-001", "app", "end")
        self.assertEqual(self.frame(e), 14)

    def test_slow_handshake_is_where_the_delay_starts(self):
        t = analyse_batches(self.tmp.name, [self.events])
        self.assertEqual(t["tls-002"].delay_phase, "tls")
        self.assertGreater(t["tls-002"].phases["tls"].duration_ms, 590)
        for rid in ("tls-001", "tls-003", "tls-004", "tls-005"):
            self.assertIsNone(t[rid].delay_phase, rid)

    def test_agrees_with_curl_within_tolerance(self):
        # Roadmap criterion: TLS agrees with curl within max(5 ms, 10%).
        t = analyse_batches(self.tmp.name, [self.events, curl_events()])
        for rid in ("tls-001", "tls-002", "tls-003", "tls-004"):
            ph = t[rid].phases["tls"]
            wire = ph.duration_ms
            other = [o for o in ph.others if o.status == "observed"]
            self.assertEqual(len(other), 1, rid)
            self.assertLessEqual(abs(other[0].duration_ms - wire), max(5.0, 0.1 * wire), rid)

    def test_missing_keylog_file_is_an_error(self):
        with self.assertRaises(pcap.PcapError):
            pcap.convert(PCAP, "lab", "tls", keylog=os.path.join(self.tmp.name, "nope.txt"))


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class TlsWithoutKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events, _ = pcap.convert(PCAP, "lab", "nokey")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_one_entry_per_connection_named_by_position_with_sni(self):
        rids = sorted({e["request_id"] for e in self.events if e.get("request_id")})
        self.assertEqual(rids, [f"tls.pcap:tcp{i}#1" for i in range(4)])
        hosts = {e["request_id"]: e["host"] for e in self.events if e.get("request_id")}
        self.assertEqual(hosts["tls.pcap:tcp1#1"], "slow-tls.lab.test")

    def test_app_is_unknown_not_guessed_but_slow_tls_still_found(self):
        self.assertFalse([e for e in self.events if e["phase"] in ("app", "transfer")])
        t = analyse_batches(self.tmp.name, [self.events], "nokey")
        slow = t["tls.pcap:tcp1#1"]
        self.assertEqual(slow.delay_phase, "tls")
        self.assertEqual(slow.phases["app"].status, "unknown")
        self.assertIn("finding L1", " ".join(e.get("correlation") or "" for e in self.events))

    def test_dns_joined_by_sni(self):
        rea_dns = rea_packets("26-inspect_packet_capture-tls-dns.json")
        names = {p["dns.qry.name"] for p in rea_dns}
        self.assertIn("slow-tls.lab.test", names)
        d = [e for e in self.events if e["phase"] == "dns" and e.get("request_id") == "tls.pcap:tcp1#1"]
        self.assertEqual({e["edge"] for e in d}, {"start", "end"})


if __name__ == "__main__":
    unittest.main()
