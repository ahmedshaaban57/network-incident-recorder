"""M2: retransmissions are noted in the detail; durations are not changed."""
import os
import tempfile
import unittest
from unittest import mock

from helpers import HAVE_TSHARK
import pcapgen
from nir.adapters import pcap

HEAD = b"HTTP/1.1 200 OK\r\nContent-Length: 300\r\n\r\n"


def _convert_pcap(tmp, name, frames):
    path = os.path.join(tmp, name)
    pcapgen.write_pcap(path, frames)
    return pcap.convert(path, "b", "s")[0]


def _find(events, phase, edge):
    return next(e for e in events if e["phase"] == phase and e["edge"] == edge)


def _ms(a, b):
    from nir.schema import parse_ts
    return (parse_ts(b["ts"]) - parse_ts(a["ts"])) / 1000


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class RealTsharkRetransmissions(unittest.TestCase):
    def test_retransmitted_syn_is_measured_from_the_first_syn_and_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            flow, _, _ = pcapgen.http_flow(10.0, syn_twice=True,
                                           response=[(0.1, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")])
            ev = _convert_pcap(tmp, "syn.pcap", flow)
        start, end = _find(ev, "tcp", "start"), _find(ev, "tcp", "end")
        self.assertEqual(start["detail"], "frame 1 SYN; SYN retransmitted (frames 1, 2); measured from the first SYN")
        self.assertEqual(end["detail"], "frame 3 SYN-ACK")
        self.assertAlmostEqual(_ms(start, end), 1010, delta=1)   # from the FIRST syn

    def test_retransmitted_response_segment_is_counted_in_transfer(self):
        with tempfile.TemporaryDirectory() as tmp:
            flow, _, _ = pcapgen.http_flow(10.0, response=[(0.1, HEAD + b"A" * 100), (0.2, b"B" * 200)],
                                           resend=(0,))
            ev = _convert_pcap(tmp, "seg.pcap", flow)
        self.assertEqual(_find(ev, "tcp", "start")["detail"], "frame 1 SYN")
        self.assertEqual(_find(ev, "app", "end")["detail"], "frame 5 first response payload byte")
        self.assertIn("1 retransmitted segment(s) in this phase (frame 6)", _find(ev, "transfer", "end")["detail"])

    def test_clean_flow_has_no_retransmission_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            flow, _, _ = pcapgen.http_flow(10.0, response=[(0.1, HEAD + b"A" * 100), (0.2, b"B" * 200)])
            ev = _convert_pcap(tmp, "clean.pcap", flow)
        self.assertFalse([e for e in ev if "retransmi" in e["detail"]])


def _row(n, t, stream="0", src="40000", dst="80", syn=False, ack=True, length=0, **kw):
    row = {"frame.number": str(n), "frame.time_epoch": f"{t:.6f}", "tcp.stream": stream,
           "tcp.srcport": src, "tcp.dstport": dst, "tcp.flags.syn": str(syn).lower(),
           "tcp.flags.ack": str(ack).lower(), "tcp.len": str(length)}
    row.update(kw)
    return row


class SyntheticRows(unittest.TestCase):
    def _convert(self, rows):
        with mock.patch.object(pcap, "run_tshark", return_value=rows), \
                mock.patch.object(pcap, "tshark_version", return_value="tshark test"):
            return pcap.convert(__file__, "b", "s")[0]

    def _rows(self, flags_on=()):
        req = {"http.request": "true", "http.request.method": "GET", "http.request.uri": "/",
               "http.host": "h.test", "http.request.line": ["X-Request-ID: r1"]}
        rows = [_row(1, 1.0, syn=True, ack=False, dst="80"),
                _row(2, 1.01, src="80", dst="40000", syn=True),
                _row(3, 1.02, length=40, **req),
                _row(4, 1.5, src="80", dst="40000", length=100),
                _row(5, 1.6, src="80", dst="40000", length=100),
                _row(6, 1.7, src="80", dst="40000", length=100, **{"http.response": "true", "http.request_in": "3",
                                                                    "http.response.code": "200"})]
        for n, key in flags_on:
            rows[n - 1][key] = "1"
        return rows

    def test_each_flag_kind_counts(self):
        ev = self._convert(self._rows([(4, "tcp.analysis.retransmission"), (5, "tcp.analysis.fast_retransmission"),
                                       (6, "tcp.analysis.spurious_retransmission")]))
        self.assertEqual(_find(ev, "app", "end")["detail"],
                         "frame 4 first response payload byte; 1 retransmitted segment(s) in this phase "
                         "(frame 4); duration not adjusted")
        self.assertIn("2 retransmitted segment(s) in this phase (frames 5, 6)", _find(ev, "transfer", "end")["detail"])

    def test_synack_retransmission_is_named_and_end_stays_the_first(self):
        rows = self._rows()
        rows.insert(2, _row(9, 1.3, src="80", dst="40000", syn=True, **{"tcp.analysis.retransmission": "1"}))
        end = _find(self._convert(rows), "tcp", "end")
        self.assertEqual(end["detail"], "frame 2 SYN-ACK; SYN-ACK retransmitted (frames 2, 9); "
                                        "measured from the first SYN-ACK")

    def test_retransmission_after_the_response_is_named(self):
        # hard-test gap L1: on a server-side capture the client lost the response and the server
        # resent it after the last response frame
        rows = self._rows() + [_row(7, 1.9, src="80", dst="40000", length=100,
                                    **{"tcp.analysis.retransmission": "1"})]
        end = _find(self._convert(rows), "transfer", "end")
        self.assertIn("1 segment(s) retransmitted after this frame (frame 7)", end["detail"])
        self.assertIn("received the response later", end["detail"])

    def test_no_flags_gives_the_plain_details(self):
        ev = self._convert(self._rows())
        self.assertEqual([e["detail"] for e in ev if e["phase"] in ("tcp", "app", "transfer")],
                         ["frame 1 SYN", "frame 2 SYN-ACK", "frame 3 GET /",
                          "frame 4 first response payload byte", "frame 4 first response payload byte",
                          "frame 6 completes HTTP 200 response"])


if __name__ == "__main__":
    unittest.main()
