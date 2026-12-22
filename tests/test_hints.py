"""M5: every unknown / ambiguous / not recorded reason has a "how to get this next time" hint."""
import os
import re
import tempfile
import unittest

from helpers import HAVE_TSHARK, ROOT
from nir import hints, importer, report, store, web
from nir.adapters import pcap
from nir.adapters.common import write_jsonl
from nir.schema import PHASES
from nir.timeline import analyse

TIMELINE = os.path.join(ROOT, "nir", "timeline.py")


def _analyse(tmp, events, name="h"):
    path = os.path.join(tmp, name + ".jsonl")
    with open(path, "w") as fh:
        write_jsonl(events, fh)
    conn = store.connect(os.path.join(tmp, name + ".db"))
    importer.import_file(conn, path)
    a = analyse(conn, "b", "s")
    conn.close()
    return a


def _ev(phase, edge, ts, **kw):
    return dict({"ts": ts, "branch": "b", "service": "s", "phase": phase, "edge": edge,
                 "request_id": "r1"}, **kw)


class Registry(unittest.TestCase):
    def test_every_reason_template_has_a_hint_and_nothing_else_does(self):
        self.assertEqual(set(hints.REASONS), set(hints.HINTS))

    def test_every_phase_and_edge_combination_has_a_hint(self):
        for phase in PHASES:
            self.assertTrue(hints.hint_for(phase, ["no_events"], []), phase)
            for missing in ("start", "end", "start or end"):
                self.assertTrue(hints.hint_for(phase, ["missing_edge"], [], missing), (phase, missing))
        for key in hints.REASONS:
            if key not in ("no_events", "missing_edge"):
                self.assertTrue(hints.hint_for("dns", [key], []), key)

    def test_every_hint_is_one_plain_sentence_or_two(self):
        flat = []
        for v in hints.HINTS.values():
            flat += list(v.values()) if isinstance(v, dict) else [v]
        for h in flat:
            self.assertTrue(h.endswith("."), h)
            self.assertLessEqual(len(h), 260, h)

    def test_timeline_builds_every_reason_through_the_registry(self):
        # A reason written as a plain string in timeline.py would have no hint: this fails for it.
        with open(TIMELINE) as fh:
            src = fh.read()
        sites = re.findall(r"\bres\.reason\s*\+?=\s*(.*)", src)
        self.assertGreaterEqual(len(sites), 8)
        for rhs in sites:   # the one allowed exception is the "not performed" text, which is not a gap
            self.assertTrue("why(" in rhs or "source marked phase as skipped" in rhs, rhs)
        for m in re.finditer(r"why\(\s*\"(\w+)\"", src):
            self.assertIn(m.group(1), hints.REASONS)

    def test_registry_templates_still_render_the_old_wording(self):
        self.assertEqual(hints.reason("missing_edge", phase="dns", missing="start or end"),
                         "no dns start or end event")
        self.assertEqual(hints.reason("no_events", phase="tls"), "no tls events at all")


class InTheReports(unittest.TestCase):
    def test_missing_dns_start_gets_the_capture_timing_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            evs = [_ev("dns", "end", "2026-01-01T00:00:01Z"),
                   _ev("tcp", "start", "2026-01-01T00:00:02Z"), _ev("tcp", "end", "2026-01-01T00:00:02.010Z"),
                   _ev("app", "start", "2026-01-01T00:00:03Z"), _ev("app", "end", "2026-01-01T00:00:03.1Z")]
            a = _analyse(tmp, evs)
        dns = a.requests[0].phases["dns"]
        self.assertEqual(dns.reason, "no dns start event")
        self.assertIn("Start the capture before the client sends the DNS query", dns.hint)
        self.assertIn("how to get this next time: Start the capture", report.render_text(a))
        self.assertIn("*How to get this next time:* Start the capture", report.render_markdown(a))
        self.assertIn("How to get this next time", web._analysis_html(a, ""))
        self.assertIn('"hint"', report.render_json(a))
        # not recorded phases (tls, transfer) carry a hint for the viewer's tooltip
        self.assertIn("plain HTTP nothing is missing", a.requests[0].phases["tls"].hint)

    def test_unjoined_event_has_a_join_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            evs = [_ev("dns", "start", "2026-01-01T00:00:01Z"),
                   dict(_ev("dns", "end", "2026-01-01T00:00:01.5Z"), request_id=None)]
            evs[1].pop("request_id")
            a = _analyse(tmp, evs)
        self.assertEqual(a.unjoined[0].reason, "event carries no request_id or conn_id")
        self.assertIn("Add a request_id or conn_id", a.unjoined[0].hint)
        self.assertIn("how to join it next time", report.render_text(a))

    def test_observed_phases_have_no_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            evs = [_ev(p, e, f"2026-01-01T00:00:0{i}Z") for i, (p, e) in enumerate(
                [("dns", "start"), ("dns", "end"), ("tcp", "start"), ("tcp", "end"), ("app", "start"), ("app", "end")])]
            a = _analyse(tmp, evs)
        self.assertEqual([p.hint for p in a.requests[0].phases.values() if p.status == "observed"],
                         ["", "", ""])
        self.assertNotIn("how to get this next time: Start", report.render_text(a))


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class GoldenFromRealCaptures(unittest.TestCase):
    def _report(self, pcap_path, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            events, _ = pcap.convert(pcap_path, "b", "s", **kw)
            a = _analyse(tmp, events)
        return a, report.render_text(a), report.render_markdown(a)

    def test_https_without_keys_tells_to_use_sslkeylogfile(self):
        a, text, md = self._report(os.path.join(ROOT, "evidence", "lab-tls", "tls.pcap"))
        self.assertTrue(any(t.phases["app"].status == "unknown" for t in a.requests))
        self.assertIn("SSLKEYLOGFILE", text)
        self.assertIn("SSLKEYLOGFILE", md)
        self.assertIn("--tls-keylog", md)
        self.assertIn("SSLKEYLOGFILE", web._analysis_html(a, ""))

    def test_https_with_keys_has_no_such_hint(self):
        _, text, md = self._report(os.path.join(ROOT, "evidence", "lab-tls", "tls.pcap"),
                                   keylog=os.path.join(ROOT, "evidence", "lab-tls", "tls-keylog.txt"))
        self.assertNotIn("SSLKEYLOGFILE", text + md)

    def test_quic_app_time_points_at_the_key_log_or_app_events(self):
        a, text, md = self._report(os.path.join(ROOT, "evidence", "lab-quic", "quic.pcap"))
        for report in (text, md):
            self.assertIn("This connection is HTTP/3 and the capture has no session keys", report)
            self.assertIn("App-side events", report)


if __name__ == "__main__":
    unittest.main()
