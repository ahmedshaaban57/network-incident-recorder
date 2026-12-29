"""Light version of the hard tests, part `data` (tests/hard/data_*.py): honesty tests and a 20-iteration
fuzz per importer, using repo fixtures only (no network, no downloads).

The heavy run (`python3 -m tests.hard.data_main`) does 200 iterations, public captures and a big file.
Tests that expose a real NIR bug are marked `unittest.expectedFailure` with the bug named in a comment, so
the suite stays green and the bug stays visible; when phase 4 fixes a bug the test will report an
"unexpected success", which is the signal to remove the marker.
"""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import helpers  # noqa: E402,F401  (finds the Wireshark tools when only NIR_TSHARK is set)
from tests.hard import data_cli, data_fuzz, data_honesty, data_public  # noqa: E402
from tests.hard.data_common import have_pcap_tools  # noqa: E402

NEEDS_TOOLS = unittest.skipUnless(have_pcap_tools(), "tshark and editcap are not installed: packet-level honesty tests cannot run (NOT RUN, not passed)")
ITERATIONS = 20
HANG_SECONDS = 15   # the heavy run uses 60 s; every healthy input finishes in well under a second


def _assert_all_pass(test, cases):
    bad = [c for c in cases if c["status"] == "FAIL"]
    test.assertTrue(cases, "no cases were produced")
    test.assertFalse(bad, f"{len(bad)} of {len(cases)} cases failed, first: {bad[0]['id']}: {bad[0]['detail']}" if bad else "")


class HonestyEvents(unittest.TestCase):
    """Remove every edge of a full timeline, one at a time: the phase must become unknown, never a number."""

    def run_fixture(self, name):
        with tempfile.TemporaryDirectory() as w:
            return data_honesty.run_events(name, w)

    def test_incident_2026_12_10(self):
        _assert_all_pass(self, self.run_fixture("incident-2026-12-10"))

    @NEEDS_TOOLS
    def test_lab(self):
        _assert_all_pass(self, self.run_fixture("lab"))

    @NEEDS_TOOLS
    def test_lab_tls(self):
        _assert_all_pass(self, self.run_fixture("lab-tls"))

    @NEEDS_TOOLS
    def test_compare_all_but_composites(self):
        cases = [c for c in self.run_fixture("compare") if "dns+wait" not in c["id"]]
        _assert_all_pass(self, cases)

    @NEEDS_TOOLS
    def test_compare_composite_has_hint(self):
        # Was NIR bug H1 (fixed in phase 4): removing a k6 "dns+wait" edge leaves the composite span `unknown` without a hint
        # (nir/timeline.py: the hint loop covers tl.phases only, not tl.composites; report.py prints composites).
        cases = [c for c in self.run_fixture("compare") if "dns+wait" in c["id"]]
        _assert_all_pass(self, cases)


class HonestyPackets(unittest.TestCase):
    @NEEDS_TOOLS
    def test_delete_frames_lab_capture(self):
        with tempfile.TemporaryDirectory() as w:
            cases = data_honesty.packet_cases("fixtures/lab-capture/capture.pcap", None, w)
        _assert_all_pass(self, [c for c in cases if c["status"] != "NOT RUN"])

    @NEEDS_TOOLS
    def test_delete_frames_lab_tls_with_keys(self):
        with tempfile.TemporaryDirectory() as w:
            cases = data_honesty.packet_cases("evidence/lab-tls/tls.pcap", "evidence/lab-tls/tls-keylog.txt", w)
        _assert_all_pass(self, [c for c in cases if c["status"] != "NOT RUN"])


_TRUNC = {}


def _truncated():
    if "c" not in _TRUNC:
        with tempfile.TemporaryDirectory() as w:
            _TRUNC["c"] = data_public.truncated_cases("lab-capture", os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap"), w)
    return _TRUNC["c"]


class PacketRobustness(unittest.TestCase):
    @NEEDS_TOOLS
    def test_synthetic_ipv6_numbers(self):
        with tempfile.TemporaryDirectory() as w:
            _assert_all_pass(self, data_public.ipv6_synth_cases(w))

    @NEEDS_TOOLS
    def test_shuffled_packets_give_same_numbers(self):
        # Was NIR bug O1 (fixed in phase 4: run_tshark reads a time-sorted copy via reordercap): a capture whose packets are not in time order gives different numbers (some phases ambiguous,
        # a few phases a number the ordered file does not give); it relies on TShark's file-order conversation tracking
        # (nir/adapters/pcap.py: rows are sorted by frame number, never by timestamp).
        with tempfile.TemporaryDirectory() as w:
            cases = data_public.out_of_order_cases("lab-capture", os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap"), w)
        _assert_all_pass(self, [c for c in cases if "windows of" in c["id"]])

    @NEEDS_TOOLS
    def test_truncated_capture_unaffected_phases_unchanged(self):
        # Was NIR bug T1 (fixed with schema 1.10): when a cut removed the HTTP request frame, the already complete DNS
        # and TCP exchanges of that request vanished. They are now listed under the connection's own name.
        _assert_all_pass(self, _truncated())

    @NEEDS_TOOLS
    def test_truncated_capture_warns_and_never_crashes(self):
        bad = [c for c in _truncated() if c["status"] == "FAIL" and "should be unchanged" not in c["detail"]
               and "lost frames" not in c["detail"]]
        self.assertFalse(bad, bad[0]["detail"] if bad else "")


class CliEdges(unittest.TestCase):
    def test_clean_errors_not_tracebacks(self):
        # Was NIR bug E1 (fixed in phase 4, nir/cli.py main): no top-level error handling: a missing input file, a bad --started-at/--since/--threshold,
        # an unreadable --db or --out path all end in a Python traceback instead of a one-line message.
        with tempfile.TemporaryDirectory() as w:
            _assert_all_pass(self, data_cli.cases(w))


def _fuzz_test(kind, known_bug=None):
    needs = data_fuzz.SEEDS[kind][3]

    def test(self):
        if needs and not have_pcap_tools():
            self.skipTest("tshark not installed: the pcap importer cannot be fuzzed (NOT RUN)")
        with tempfile.TemporaryDirectory() as w:
            items = data_fuzz.run_kind(kind, ITERATIONS, w, timeout=HANG_SECONDS)
        bad = [i for i in items if i["status"] == "FAIL"]
        self.assertFalse(bad, f"{len(bad)} of {len(items)} fuzz inputs broke the {kind} importer; first: iteration {bad[0]['iteration']}"
                              f" ({bad[0]['mutation']}): {bad[0]['reason']} at {bad[0].get('site')}" if bad else "")
    test.__doc__ = f"{ITERATIONS} seeded mutations of a {kind} seed file through the CLI"
    return unittest.expectedFailure(test) if known_bug else test


class Fuzz(unittest.TestCase):
    pass


# Bugs F1-F5 below were fixed in phase 4 (nir/cli.py main() turns every failure into one line;
# nir/adapters/otel.py descendants() has a visited set). Kept for the record.
# Known bugs (F-numbers are this report's own labels, see tests/hard/REPORT_DATA.md):
#   F1 pcap: tshark failure on a damaged/foreign file -> PcapError traceback (nir/adapters/pcap.py run_tshark)
#   F2 curl/har/k6/otel/events: invalid JSON or deep nesting -> JSONDecodeError/RecursionError/AttributeError traceback;
#      otel also hangs forever on a span graph with a cycle (nir/adapters/otel.py descendants(), no visited set)
#   F3 zeek/otel: ZeekError/OtelError and bad UTF-8 escape as tracebacks instead of messages
#   F4 sysmon: odd input -> traceback
#   F5 add: JSON sniffing recurses on deeply nested input (nir/ingest.py _json_document)
# Was: {"pcap": "F1", "curl": "F2", "har": "F2", "k6": "F2", "otel": "F2/F3", "zeek": "F3", "sysmon": "F4",
#       "events-jsonl": "F2", "claims-jsonl": "F2", "add-autodetect": "F5"}
KNOWN: dict = {}
for _kind in data_fuzz.SEEDS:
    setattr(Fuzz, "test_fuzz_" + _kind.replace("-", "_"), _fuzz_test(_kind, KNOWN.get(_kind)))


if __name__ == "__main__":
    unittest.main()
