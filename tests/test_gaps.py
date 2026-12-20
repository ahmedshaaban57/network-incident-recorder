"""M3: a phase with missing capture data inside it is ambiguous, not observed."""
import os
import tempfile
import unittest
from unittest import mock

from helpers import HAVE_TSHARK
import pcapgen
from nir import importer, report, schema, store
from nir.adapters import pcap
from nir.adapters.common import write_jsonl
from nir.timeline import analyse
from test_retrans import _row


def _analyse(events):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "e.jsonl")
        with open(path, "w") as fh:
            write_jsonl(events, fh)
        conn = store.connect(os.path.join(tmp, "g.db"))
        res = importer.import_file(conn, path)
        assert res.rejects == 0, res.reject_messages
        a = analyse(conn, "b", "s")
        conn.close()
    return {t.request_id: t for t in a.requests}["r1"], a


class SyntheticRows(unittest.TestCase):
    REQ = {"http.request": "true", "http.request.method": "GET", "http.request.uri": "/",
           "http.host": "h.test", "http.request.line": ["X-Request-ID: r1"]}

    def _rows(self, flag=None, on=5, extra_stream=False):
        rows = [_row(1, 1.0, syn=True, ack=False),
                _row(2, 1.01, src="80", dst="40000", syn=True),
                _row(3, 1.02, length=40, **self.REQ),
                _row(4, 1.5, src="80", dst="40000", length=100),
                _row(5, 1.6, src="80", dst="40000", length=100),
                _row(6, 1.7, src="80", dst="40000", length=100,
                     **{"http.response": "true", "http.request_in": "3", "http.response.code": "200"}),
                _row(7, 1.8, length=0)]
        if flag:
            rows[on - 1][flag] = "1"
        return rows

    def _run(self, rows):
        with mock.patch.object(pcap, "run_tshark", return_value=rows), \
                mock.patch.object(pcap, "tshark_version", return_value="tshark test"):
            events = pcap.convert(__file__, "b", "s")[0]
        return _analyse(events)[0]

    def test_without_a_flag_transfer_is_observed(self):
        tl = self._run(self._rows())
        self.assertEqual(tl.phases["transfer"].status, "observed")
        self.assertEqual(tl.phases["app"].status, "observed")

    def test_lost_segment_inside_transfer_makes_transfer_ambiguous(self):
        tl = self._run(self._rows("tcp.analysis.lost_segment", on=5))
        self.assertEqual(tl.phases["transfer"].status, "ambiguous")
        self.assertEqual(tl.phases["transfer"].reason,
                         "capture incomplete: segment(s) missing before frame 5 (TShark lost_segment)")
        self.assertIsNone(tl.phases["transfer"].duration_ms)
        self.assertEqual(tl.phases["app"].status, "observed")   # the gap is after the first byte
        self.assertIn("ambiguous (capture incomplete", tl.finding)

    def test_ack_lost_segment_before_first_byte_makes_app_ambiguous(self):
        tl = self._run(self._rows("tcp.analysis.ack_lost_segment", on=4))
        self.assertEqual(tl.phases["app"].status, "ambiguous")
        self.assertIn("(TShark ack_lost_segment)", tl.phases["app"].reason)

    def test_flag_after_the_response_or_on_another_stream_changes_nothing(self):
        tl = self._run(self._rows("tcp.analysis.lost_segment", on=7))
        self.assertEqual({p.status for p in (tl.phases["app"], tl.phases["transfer"])}, {"observed"})
        rows = self._rows()
        rows.append(_row(8, 1.9, stream="9", src="41000", **{"tcp.analysis.lost_segment": "1"}))
        self.assertEqual(self._run(rows).phases["transfer"].status, "observed")

    def test_reports_say_so(self):
        tl = self._run(self._rows("tcp.analysis.lost_segment", on=5))
        # the unknown/ambiguous reason is part of the plain-text report already
        from nir.timeline import Analysis
        a = Analysis(branch="b", service="s", since=None, until=None,
                     thresholds={p: 1e9 for p in schema.PHASES}, requests=[tl], unjoined=[])
        self.assertIn("transfer: ambiguous - capture incomplete", report.render_text(a))


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class RealTshark(unittest.TestCase):
    def test_missing_segment_is_flagged_by_tshark_and_leaves_transfer_unknown_with_reason(self):
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 300\r\n\r\n"
        flow, seq, ack = pcapgen.http_flow(10.0, response=[(0.1, head + b"A" * 100)])
        flow.append((10.5, pcapgen.tcp(pcapgen.SERVER, pcapgen.CLIENT, 80, 40000, seq + 100, ack,
                                       pcapgen.ACK | pcapgen.PSH, b"B" * 100)))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "gap.pcap")
            pcapgen.write_pcap(path, flow)
            events, _ = pcap.convert(path, "b", "s")
        gapped = [e for e in events if e.get("gap")]
        self.assertEqual([(e["phase"], e["edge"]) for e in gapped], [("transfer", "start")])
        self.assertEqual(gapped[0]["gap"], "segment(s) missing before frame 6 (TShark lost_segment)")
        tl, _ = _analyse(events)
        self.assertEqual(tl.phases["transfer"].status, "unknown")
        self.assertIn("capture incomplete: segment(s) missing before frame 6", tl.phases["transfer"].reason)
        self.assertEqual(tl.phases["app"].status, "observed")


class GapAttribute(unittest.TestCase):
    EV = {"ts": "2026-01-01T00:00:00Z", "branch": "b", "service": "s", "phase": "transfer", "edge": "start"}

    def test_gap_is_optional_validated_and_only_hashed_when_present(self):
        plain = schema.normalise_event(dict(self.EV))
        self.assertNotIn("gap", plain)
        gapped = schema.normalise_event(dict(self.EV, gap="segment(s) missing before frame 5"))
        self.assertNotEqual(schema.content_hash(plain), schema.content_hash(gapped))
        with self.assertRaises(schema.SchemaError):
            schema.normalise_event(dict(self.EV, gap=3))

    def test_other_sources_can_use_it(self):
        evs = [dict(self.EV, request_id="r1", phase="transfer", edge="start", ts="2026-01-01T00:00:00Z",
                    gap="data missing"),
               dict(self.EV, request_id="r1", phase="transfer", edge="end", ts="2026-01-01T00:00:01Z")]
        tl, _ = _analyse(evs)
        self.assertEqual(tl.phases["transfer"].status, "ambiguous")


if __name__ == "__main__":
    unittest.main()
