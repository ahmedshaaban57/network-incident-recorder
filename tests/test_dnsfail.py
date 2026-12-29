"""M4: a DNS answer that is not NOERROR is a failed lookup, not a healthy one."""
import json
import os
import tempfile
import unittest

from helpers import HAVE_TSHARK
import pcapgen
from nir import importer, report, schema, store
from nir.adapters import pcap, zeek
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"


def _analyse(tmp, events):
    path = os.path.join(tmp, "e.jsonl")
    with open(path, "w") as fh:
        write_jsonl(events, fh)
    conn = store.connect(os.path.join(tmp, "d.db"))
    assert importer.import_file(conn, path).rejects == 0
    a = analyse(conn, "b", "s")
    conn.close()
    return a


def _dns_frames(t0, rcode, aaaa_rcode=None, delay=0.05):
    """A lookup of h.test (A, and AAAA if aaaa_rcode is given) answered `delay` seconds later."""
    q = lambda i, ty, t: (t, pcapgen.udp(pcapgen.CLIENT, pcapgen.RESOLVER, 5000 + i, 53,  # noqa: E731
                                         pcapgen.dns_message(i, False, 0, ty)))
    r = lambda i, ty, t, rc: (t, pcapgen.udp(pcapgen.RESOLVER, pcapgen.CLIENT, 53, 5000 + i,  # noqa: E731
                                             pcapgen.dns_message(i, True, rc, ty)))
    out = [q(1, 1, t0), r(1, 1, t0 + delay, rcode)]
    if aaaa_rcode is not None:
        out += [q(2, 28, t0 + 0.001), r(2, 28, t0 + delay + 0.001, aaaa_rcode)]
    return out


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class PcapRcode(unittest.TestCase):
    def _convert(self, frames):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "d.pcap")
            pcapgen.write_pcap(path, sorted(frames, key=lambda f: f[0]))
            events = pcap.convert(path, "b", "s")[0]
            return events, _analyse(tmp, events)

    def _with_request(self, rcode, aaaa=None):
        flow, _, _ = pcapgen.http_flow(10.5, response=[(0.1, RESPONSE)])
        return self._convert(_dns_frames(10.0, rcode, aaaa) + flow)

    def test_servfail_keeps_the_time_and_says_lookup_failed(self):
        events, a = self._with_request(2)
        end = next(e for e in events if e["phase"] == "dns" and e["edge"] == "end")
        self.assertEqual(end["failure"], "SERVFAIL")
        self.assertIn("lookup failed: SERVFAIL after 50 ms: answer h.test", end["detail"])
        tl = a.requests[0]
        dns = tl.phases["dns"]
        self.assertEqual(dns.status, "observed")
        self.assertAlmostEqual(dns.duration_ms, 50, delta=1)       # still a real measurement
        self.assertEqual(dns.failure, "lookup failed: SERVFAIL after 50 ms")
        self.assertTrue(tl.finding.startswith("DNS resolution: lookup failed: SERVFAIL after 50 ms"))
        self.assertEqual(report._cells(tl)[0], "~50 ms FAIL")
        self.assertIn("lookup failed: SERVFAIL after 50 ms", report.render_markdown(a))
        self.assertIn("dns: lookup failed: SERVFAIL", report.render_text(a))
        self.assertEqual(json.loads(report.render_json(a))["requests"][0]["phases"]["dns"]["failure"],
                         "lookup failed: SERVFAIL after 50 ms")
        self.assertIn("failed (reported as errors", report.render_summary(a))

    def test_noerror_is_unchanged(self):
        events, a = self._with_request(0)
        self.assertFalse([e for e in events if "failure" in e or "lookup failed" in e["detail"]])
        tl = a.requests[0]
        self.assertEqual(tl.phases["dns"].failure, "")
        self.assertEqual(tl.finding, "No phase exceeded its threshold.")
        self.assertNotIn("failed", report.render_summary(a))
        self.assertNotIn("failure", report.render_json(a))

    def test_nxdomain_and_unknown_codes_are_named(self):
        events, _ = self._with_request(3)
        self.assertEqual(next(e["failure"] for e in events if e.get("failure")), "NXDOMAIN")
        events, _ = self._with_request(9)
        self.assertEqual(next(e["failure"] for e in events if e.get("failure")), "RCODE 9")

    def test_one_failed_record_type_next_to_a_good_answer_is_only_mentioned(self):
        events, a = self._with_request(0, aaaa=2)
        end = next(e for e in events if e["phase"] == "dns" and e["edge"] == "end")
        self.assertNotIn("failure", end)
        self.assertIn("answered SERVFAIL while another answer succeeded", end["detail"])
        self.assertEqual(a.requests[0].finding, "No phase exceeded its threshold.")

    def test_web_viewer_shows_it(self):
        from nir import web
        events, a = self._with_request(2)
        html = web._analysis_html(a, "")
        self.assertIn("50 ms FAIL", html)
        self.assertIn("lookup failed: SERVFAIL after 50 ms", html)
        events, a = self._convert(_dns_frames(10.0, 3))
        self.assertIn("lookup failed: NXDOMAIN after 50 ms", web._analysis_html(a, ""))

    def test_lookup_with_no_connection_is_listed_with_its_failure(self):
        events, a = self._convert(_dns_frames(10.0, 3))
        end = next(e for e in events if e["edge"] == "end")
        self.assertEqual(end["failure"], "NXDOMAIN")
        self.assertIn("lookup failed: NXDOMAIN after 50 ms", end["detail"])
        self.assertEqual([t.phases["dns"].failure for t in a.requests], ["lookup failed: NXDOMAIN after 50 ms"])
        for text in (report.render_text(a), report.render_markdown(a)):
            self.assertIn("The DNS server found no address for h.test: NXDOMAIN.", text)
            self.assertIn("lookup failed: NXDOMAIN after 50 ms", text)


class ZeekRcode(unittest.TestCase):
    def test_nxdomain_row_uses_the_same_wording(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = [{"ts": 100.0, "uid": "U1", "trans_id": 1, "query": "h.test", "qtype_name": "A", "qtype": 1,
                     "rtt": 0.05, "rcode": 3, "rcode_name": "NXDOMAIN", "rejected": True}]
            http = [{"ts": 101.0, "uid": "U2", "trans_depth": 1, "method": "GET", "host": "h.test", "uri": "/",
                     "request_id": "r1", "nir_reply_ts": 101.2, "nir_reply_done_ts": 101.3}]
            for name, data in (("dns", rows), ("http", http)):
                with open(os.path.join(tmp, name + ".log"), "w") as fh:
                    fh.write("".join(json.dumps(r) + "\n" for r in data))
            events, _ = zeek.convert(tmp, "b", "s")
            end = next(e for e in events if e["phase"] == "dns" and e["edge"] == "end")
            self.assertEqual(end["failure"], "NXDOMAIN")
            self.assertTrue(end["detail"].startswith("lookup failed: NXDOMAIN after 50 ms: answer h.test"))
            self.assertEqual(_analyse(tmp, events).requests[0].phases["dns"].failure,
                             "lookup failed: NXDOMAIN after 50 ms")


class Wording(unittest.TestCase):
    def test_lookup_failed_text(self):
        self.assertEqual(schema.lookup_failed("SERVFAIL"), "lookup failed: SERVFAIL")
        self.assertEqual(schema.lookup_failed("SERVFAIL", 4.25), "lookup failed: SERVFAIL after 4.2 ms")
        self.assertEqual(schema.lookup_failed("NXDOMAIN", 1500.4), "lookup failed: NXDOMAIN after 1500 ms")

    def test_failure_attribute_is_optional_and_validated(self):
        ev = {"ts": "2026-01-01T00:00:00Z", "branch": "b", "service": "s", "phase": "dns", "edge": "end"}
        self.assertNotIn("failure", schema.normalise_event(dict(ev)))
        self.assertEqual(schema.normalise_event(dict(ev, failure="REFUSED"))["failure"], "REFUSED")
        with self.assertRaises(schema.SchemaError):
            schema.normalise_event(dict(ev, failure=""))


if __name__ == "__main__":
    unittest.main()
