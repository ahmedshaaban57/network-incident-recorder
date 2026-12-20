"""Acceptance tests for browser-made HARs: Playwright 1.66.0 recordHar with Chrome 158.

REA side (real REA 7.1.0 calls, docs/evidence/rea-7.1.0/):
  19 capture_process_scenario ran lab/run_browser_capture.sh (exit 0) and recorded
     evidence/lab-browser/ (chrome.har, browser.pcap).
  20 inspect_web_network_capture decoded chrome.har losslessly.
  21/22/23 inspect_packet_capture: REA's TShark view of browser.pcap (DNS, TCP/HTTP, request ids).
Independent side: the wire (the pcap) for what the HAR claims, and nir's own pcap converter.
"""
import json
import os
import tempfile
import unittest
from contextlib import closing
from datetime import datetime
from decimal import Decimal

from helpers import HAVE_TSHARK, ROOT, by_frame, rea_packets
from nir import importer, store
from nir.adapters import har, pcap
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

LAB = os.path.join(ROOT, "evidence", "lab-browser")
HAR = os.path.join(LAB, "chrome.har")


def rea_har():
    with open(os.path.join(ROOT, "docs", "evidence", "rea-7.1.0",
                           "20-inspect_web_network_capture-chrome-har.json")) as fh:
        d = json.load(fh)
    assert d["server_info"]["version"] == "7.1.0"
    res = [m["msg"] for m in d["transcript"] if m["dir"] == "server->client"][-1]["result"]
    sc = res.get("structuredContent") or json.loads(res["content"][0]["text"])
    return sc["normalized_result"]


def epoch(iso):
    return Decimal(str(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()))


def db_from(tmp, batches):
    with closing(store.connect(os.path.join(tmp, "b.db"))) as conn:
        for name, evs in batches:
            p = os.path.join(tmp, name + ".jsonl")
            with open(p, "w", encoding="utf-8") as fh:
                write_jsonl(evs, fh)
            importer.import_file(conn, p)
        return {t.request_id: t for t in analyse(conn, "b", "web").requests}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.rea = rea_har()
        self.rec = {r["reported"]["request"]["url"] + "|" +
                    [h["value"] for h in r["reported"]["request"]["headers"]
                     if h["name"].lower() == "x-request-id"][0]: r["reported"]
                    for r in self.rea["records"]}

    def entry(self, rid):
        return next(v for k, v in self.rec.items() if k.endswith("|" + rid))


class B1CleartextSsl(Base):
    """B1: an http:// entry carries ssl about dns + connect, and `time` counts it again."""

    def test_rea_sees_positive_ssl_on_cleartext(self):
        e = self.entry("chrome-001")
        self.assertTrue(e["request"]["url"].startswith("http://"))
        t = e["timings"]
        self.assertGreater(t["ssl"], t["connect"])               # impossible under HAR 1.2
        self.assertAlmostEqual(t["ssl"], t["dns"] + t["connect"], delta=2)
        self.assertGreater(e["time"], 1500)                      # vs ~805 ms on the wire

    @unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
    def test_wire_has_no_tls_and_request_took_805ms(self):
        dns = by_frame(rea_packets("21-inspect_packet_capture-browser-dns.json"))
        tcp = by_frame(rea_packets("22-inspect_packet_capture-browser-tcp-http.json"))
        self.assertEqual(tcp[8]["http.request.uri"], "/delay/0")  # plain HTTP right after SYN
        total = float(tcp[12]["frame.time_epoch"]) - float(dns[2]["frame.time_epoch"])
        self.assertLess(total, 0.81)

    def test_nir_skips_tls_and_keeps_tcp_positive(self):
        evs, _ = har.convert(HAR, "b", "web")
        req = db_from(self.tmp.name, [("har", evs)])["chrome-001"]
        self.assertEqual(req.phases["tls"].status, "not performed")
        self.assertAlmostEqual(req.phases["tcp"].duration_ms, 0.693, places=2)
        self.assertAlmostEqual(req.phases["dns"].duration_ms, 796.014, places=2)


class B2MinusOneIsNotReuse(Base):
    """B2: dns/connect = -1 although Chrome resolved and connected just before startedDateTime."""

    @unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
    def test_rea_wire_shows_lookup_and_syn_before_har_start(self):
        e = self.entry("chrome-002")
        self.assertEqual((e["timings"]["dns"], e["timings"]["connect"]), (-1, -1))
        start = epoch(e["startedDateTime"])
        dns = by_frame(rea_packets("21-inspect_packet_capture-browser-dns.json"))
        tcp = by_frame(rea_packets("22-inspect_packet_capture-browser-tcp-http.json"))
        self.assertEqual(dns[17]["dns.qry.name"], "app-chrome.lab.test")
        self.assertEqual(tcp[20]["tcp.flags.syn"], "True")
        self.assertEqual(tcp[20]["tcp.stream"], "1")              # a NEW connection
        self.assertLess(Decimal(tcp[20]["frame.time_epoch"]), start)

    def test_har_alone_reports_unknown_not_skipped(self):
        evs, _ = har.convert(HAR, "b", "web")
        req = db_from(self.tmp.name, [("har", evs)])["chrome-002"]
        self.assertEqual(req.phases["dns"].status, "unknown")
        self.assertEqual(req.phases["tcp"].status, "unknown")
        self.assertEqual(req.phases["tls"].status, "not performed")      # http:// URL
        self.assertEqual(req.delay_phase, "app")

    @unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
    def test_with_pcap_the_lookup_and_connect_are_measured(self):
        batches = [("har", har.convert(HAR, "b", "web")[0]),
                   ("pcap", pcap.convert(os.path.join(LAB, "browser.pcap"), "b", "web")[0])]
        req = db_from(self.tmp.name, batches)["chrome-002"]
        self.assertEqual(req.phases["dns"].status, "observed")
        self.assertLess(req.phases["dns"].duration_ms, 5)
        self.assertEqual(req.phases["tcp"].status, "observed")
        self.assertIn("Application response", req.finding)


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class B3RepeatedRequestId(Base):
    """B3: the page's extra header also goes on /favicon.ico; the HAR has no favicon entries."""

    def test_rea_sees_same_id_on_favicon_and_har_omits_it(self):
        reqs = rea_packets("23-inspect_packet_capture-browser-request-ids.json")
        fav = [p for p in reqs if p["http.request.uri"] == "/favicon.ico"]
        self.assertEqual(len(fav), 5)
        self.assertIn("X-Request-ID: chrome-001", "".join(by_frame(reqs)[14]["http.request.line"]))
        self.assertEqual(self.rea["total_records"], 5)             # wire: 10 requests

    def test_nir_keeps_requests_apart(self):
        evs, _ = pcap.convert(os.path.join(LAB, "browser.pcap"), "b", "web")
        reqs = db_from(self.tmp.name, [("pcap", evs)])
        self.assertIn("chrome-001~2", reqs)
        r1 = reqs["chrome-001"]
        self.assertEqual(r1.phases["tcp"].status, "observed")      # not "ambiguous"
        self.assertLess(r1.phases["transfer"].duration_ms, 5)      # favicon stall not merged
        self.assertIn("earlier request in frame 8", reqs["chrome-001~2"].phases["app"].start.raw)


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class B4ChromeDnsRetry(Base):
    """B4: Chrome's resolver retries a lost A query with a new id; dns.time misses the second."""

    def test_rea_dns_time_and_nir_chain(self):
        dns = by_frame(rea_packets("21-inspect_packet_capture-browser-dns.json"))
        self.assertNotEqual(dns[36]["dns.id"], dns[41]["dns.id"])
        self.assertNotIn("dns.retransmission", dns[41])
        self.assertLess(float(dns[42]["dns.time"]), 0.001)
        evs, _ = pcap.convert(os.path.join(LAB, "browser.pcap"), "b", "web")
        req = db_from(self.tmp.name, [("pcap", evs)])["chrome-003"]
        self.assertGreater(req.phases["dns"].duration_ms, 1000)
        har_dns = self.entry("chrome-003")["timings"]["dns"]
        self.assertAlmostEqual(req.phases["dns"].duration_ms, har_dns, delta=max(5, har_dns * 0.1))


if __name__ == "__main__":
    unittest.main()
