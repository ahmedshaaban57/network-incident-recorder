"""QUIC / HTTP/3 handshake timing from pcaps: aioquic 1.9.3 client and server (lab only).

REA side (real REA 7.1.0 calls, docs/evidence/rea-7.1.0/):
  33 capture_process_scenario ran lab/run_quic_capture.sh (exit 0) and recorded evidence/lab-quic/.
  34 inspect_packet_capture: REA's TShark view of every QUIC datagram in quic.pcap, without keys
     (REA has no key-log input), i.e. what an on-call engineer sees.
  35 inspect_packet_capture: the DNS transactions in quic.pcap.
  36 search_guidance "quic http3": REA has no bundled QUIC guidance (no matches).
Independent side: nir's converter with and without the lab's key log (with keys TShark decrypts
the Handshake packets, so the client's Finished is read, not inferred), and the client's own
clock readings (client-*.json).
Lab: quic-001 fast, quic-002 server answers after 300 ms, quic-003 first Initial lost,
quic-004 DNS answer after 300 ms, quic-005 resumed session with 0-RTT data. 25 ms each way.
"""
import json
import os
import tempfile
import unittest
from contextlib import closing
from datetime import datetime

from helpers import HAVE_TSHARK, ROOT, by_frame, rea_packets
from nir import importer, store
from nir.adapters import pcap
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

LAB = os.path.join(ROOT, "evidence", "lab-quic")
PCAP = os.path.join(LAB, "quic.pcap")
KEYS = os.path.join(LAB, "quic-keylog.txt")
NAMES = ["quic-001", "quic-002", "quic-003", "quic-004", "quic-005"]
RID = {n: f"quic.pcap:quic{i}#1" for i, n in enumerate(NAMES)}


def client(name):
    with open(os.path.join(LAB, f"client-{name}.json"), encoding="utf-8") as fh:
        return json.load(fh)


def epoch(e):
    return datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp()


def analyse_events(tmp, events, service="quic"):
    p = os.path.join(tmp, "q.jsonl")
    with open(p, "w", encoding="utf-8") as fh:
        write_jsonl(events, fh)
    with closing(store.connect(os.path.join(tmp, "q.db"))) as conn:
        importer.import_file(conn, p)
        return {t.request_id: t for t in analyse(conn, "lab", service).requests}


class QuicBase(unittest.TestCase):
    keylog = None

    @classmethod
    def setUpClass(cls):
        cls.events, cls.meta = pcap.convert(PCAP, "lab", "quic", keylog=cls.keylog)
        cls.rea = by_frame(rea_packets("34-inspect_packet_capture-quic-handshake.json"))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def ev(self, name, phase, edge):
        return [e for e in self.events if e.get("request_id") == RID[name] and e["phase"] == phase
                and e["edge"] == edge]

    def frame(self, e):
        return int(e["detail"].split()[1])


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class QuicWithoutKeys(QuicBase):
    def test_one_entry_per_connection_with_sni(self):
        rids = sorted({e["request_id"] for e in self.events if e.get("request_id")})
        self.assertEqual(rids, sorted(RID.values()))
        for name in NAMES:
            self.assertEqual(self.ev(name, "tls", "start")[0]["host"], client(name)["host"])

    def test_handshake_edges_are_the_frames_rea_shows(self):
        # REA call 34: the start is the client's first Initial (long header, type 0, CRYPTO offset
        # 0); the end is a client Handshake packet (type 2) and the client's next datagram is its
        # first short-header (1-RTT) packet.
        for name in NAMES:
            s, = self.ev(name, "tls", "start")
            e, = self.ev(name, "tls", "end")
            p = self.rea[self.frame(s)]
            self.assertIn(p["udp.dstport"], ("4433", "4434"), name)
            self.assertEqual(p["quic.long.packet_type"], "0", name)
            self.assertIn("0", str(p["quic.crypto.offset"]), name)
            port = p["udp.srcport"]
            end = self.rea[self.frame(e)]
            self.assertEqual(end["udp.srcport"], port, name)
            self.assertIn("2", str(end["quic.long.packet_type"]), name)
            nxt = next(self.rea[n] for n in sorted(self.rea) if n > self.frame(e)
                       and self.rea[n]["udp.srcport"] == port)
            self.assertEqual(str(nxt["quic.header_form"]), "0", name)

    def test_tcp_skipped_app_and_transfer_unknown(self):
        # Q2/Q3: no TCP at all; nothing on the wire separates request, response and tickets.
        self.assertFalse([e for e in self.events if e["phase"] in ("app", "transfer")])
        t = analyse_events(self.tmp.name, self.events)
        for name in NAMES:
            r = t[RID[name]]
            self.assertEqual(r.phases["tcp"].status, "not performed", name)
            self.assertEqual(r.phases["app"].status, "unknown", name)
            self.assertEqual(r.phases["tls"].status, "observed", name)
        self.assertIn("finding Q2", " ".join(e.get("correlation") or "" for e in self.events))

    def test_slow_server_is_not_blamed_on_anything(self):
        # quic-002: the server waits 300 ms (client saw it), but that is inside encrypted 1-RTT
        # packets. nir must not move it into tls or invent an app time.
        c = client("quic-002")
        self.assertGreater(c["first_byte"] - c["request_sent"], 0.3)
        t = analyse_events(self.tmp.name, self.events)
        r = t[RID["quic-002"]]
        self.assertLess(r.phases["tls"].duration_ms, 100)
        self.assertIsNone(r.delay_phase)

    def test_lost_initial_keeps_the_first_initial_as_start(self):
        # Q4: like a DNS retransmission (T1), a resent ClientHello does not restart the clock.
        s, = self.ev("quic-003", "tls", "start")
        self.assertIn("ClientHello sent again", s["detail"])
        t = analyse_events(self.tmp.name, self.events)
        r = t[RID["quic-003"]]
        self.assertGreater(r.phases["tls"].duration_ms, 200)
        self.assertEqual(r.delay_phase, "tls")
        for name in ("quic-001", "quic-005"):
            self.assertNotIn("sent again", self.ev(name, "tls", "start")[0]["detail"])

    def test_slow_dns_is_where_the_delay_starts(self):
        t = analyse_events(self.tmp.name, self.events)
        r = t[RID["quic-004"]]
        self.assertEqual(r.delay_phase, "dns")
        self.assertGreater(r.phases["dns"].duration_ms, 290)
        self.assertIsNotNone(r.phases["dns"].start)
        rea_dns = {p["dns.qry.name"] for p in rea_packets("35-inspect_packet_capture-quic-dns.json")}
        self.assertIn("slow-dns.lab.test", rea_dns)
        d, = self.ev("quic-004", "dns", "start")
        self.assertIn("first QUIC Initial frame", d["correlation"])

    def test_zero_rtt_is_noted(self):
        self.assertIn("0-RTT data in frame", self.ev("quic-005", "tls", "start")[0]["detail"])
        self.assertTrue(client("quic-005")["early_data_accepted"])
        for name in NAMES[:4]:
            self.assertNotIn("0-RTT", self.ev(name, "tls", "start")[0]["detail"])

    def test_agrees_with_the_clients_own_clock(self):
        # The client's clock starts before it builds its first Initial in Python (5-10 ms in this
        # run), so it can only be longer than the wire time, never shorter.
        for name in NAMES:
            c = client(name)
            s, = self.ev(name, "tls", "start")
            e, = self.ev(name, "tls", "end")
            wire = (epoch(e) - epoch(s)) * 1000
            own = (c["handshake_done"] - c["connect_start"]) * 1000
            self.assertGreaterEqual(own, wire - 1, name)
            self.assertLess(own - wire, 15, name)


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class QuicWithKeys(QuicBase):
    keylog = KEYS

    def test_inferred_finished_is_the_decrypted_finished(self):
        # Q1: with the key log TShark decrypts the Handshake packets and shows the Finished
        # (handshake type 20). Without keys nir infers the same frame for every connection.
        nokey, _ = pcap.convert(PCAP, "lab", "quic")
        for name in NAMES:
            e, = self.ev(name, "tls", "end")
            self.assertIn("decrypted with the TLS key log", e["detail"])
            other = [x for x in nokey if x.get("request_id") == RID[name] and x["phase"] == "tls"
                     and x["edge"] == "end"]
            self.assertEqual(self.frame(other[0]), self.frame(e), name)

    def test_decrypted_finished_is_not_a_resent_clienthello(self):
        # The Finished starts at CRYPTO offset 0 of the Handshake level; it must not be counted
        # as a second ClientHello.
        for name in ("quic-001", "quic-002", "quic-004", "quic-005"):
            self.assertNotIn("sent again", self.ev(name, "tls", "start")[0]["detail"])
        self.assertIn("sent again", self.ev("quic-003", "tls", "start")[0]["detail"])


def row(n, sport, dport, ts, conn="0", form="1", ltype=None, hs=None, off=None, sni=None,
        version="0x00000001", v2type=None):
    r = {"frame.number": str(n), "frame.time_epoch": f"{1797400000 + ts / 1000:.6f}",
         "udp.srcport": sport, "udp.dstport": dport, "quic.connection.number": conn,
         "quic.header_form": form}
    if form != "0":
        r["quic.version"] = version
    for k, v in (("quic.long.packet_type", ltype), ("quic.long.packet_type_v2", v2type),
                 ("tls.handshake.type", hs), ("quic.crypto.offset", off),
                 ("tls.handshake.extensions_server_name", sni)):
        if v is not None:
            r[k] = v
    return r


class QuicSyntheticRows(unittest.TestCase):
    """Rules that the lab cannot easily produce, on hand-made TShark rows (no tshark needed)."""

    def test_connection_without_clienthello_is_skipped(self):
        rows = [row(1, "443", "5000", 0, ltype="2"), row(2, "5000", "443", 1, form="0")]
        self.assertEqual(pcap._quic_connections(rows), [])

    def test_no_1rtt_packet_means_no_end(self):
        rows = [row(1, "5000", "443", 0, ltype="0", hs="1", off="0", sni="a.test"),
                row(2, "443", "5000", 50, ltype=["0", "2"], hs="2")]
        q, = pcap._quic_connections(rows)
        self.assertIsNone(q["end"])
        evs = pcap._quic_events(lambda ts, ph, ed, i, d, **kw: dict(kw, phase=ph, edge=ed, detail=d),
                                {int(r["frame.number"]): r for r in rows}, q, "x.pcap", None)
        self.assertEqual([(e["phase"], e["edge"]) for e in evs], [("tcp", "skipped"), ("tls", "start")])
        self.assertIn("handshake end not visible", evs[1]["detail"])

    def test_quic_v2_packet_types(self):
        # RFC 9369: v2 Initial = 1, Handshake = 3. Using the v1 table would read them as 0-RTT
        # and Retry.
        v2 = "0x6b3343cf"
        rows = [row(1, "5000", "443", 0, ltype="1", v2type="1", hs="1", off="0", version=v2),
                row(2, "443", "5000", 50, ltype="1", v2type="1", version=v2),
                row(3, "443", "5000", 51, ltype="3", v2type="3", version=v2),
                row(4, "5000", "443", 60, ltype="3", v2type="3", version=v2),
                row(5, "5000", "443", 61, form="0")]
        q, = pcap._quic_connections(rows)
        self.assertEqual((q["version"], q["start"], q["end"], q["zero_rtt"], q["retry"]),
                         ("v2", 1, 4, None, None))

    def test_finished_window_reported(self):
        rows = [row(1, "5000", "443", 0, ltype="0", hs="1", off="0"),
                row(2, "443", "5000", 50, ltype=["0", "2"], hs="2"),
                row(3, "5000", "443", 52, ltype="2"),       # ACK-only Handshake packet
                row(4, "443", "5000", 90, ltype="2"),       # rest of the server's flight
                row(5, "5000", "443", 91, ltype="2"),
                row(6, "5000", "443", 93, ltype="2"),
                row(7, "5000", "443", 93.1, form="0")]
        q, = pcap._quic_connections(rows)
        self.assertEqual((q["end"], q["window"]), (6, [5, 6]))


if __name__ == "__main__":
    unittest.main()
