"""M1: a capture cut short is read up to the cut, with a warning, instead of being rejected."""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from helpers import HAVE_TSHARK, ROOT
from nir import cli, importer, report, store
from nir.adapters import pcap
from nir.timeline import analyse

CAPTURE = os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap")


def _cut(tmp, n, name="cut.pcap"):
    out = os.path.join(tmp, name)
    with open(CAPTURE, "rb") as fh:
        data = fh.read()
    with open(out, "wb") as fh:
        fh.write(data[:-n])
    return out


def _fake(returncode, stderr, stdout="[]"):
    return mock.Mock(returncode=returncode, stderr=stderr, stdout=stdout)


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class TruncatedCapture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cut = _cut(cls.tmp.name, 37)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_cut_capture_converts_with_warning_and_same_events(self):
        full_ev, full_meta = pcap.convert(CAPTURE, "lab", "lab-web")
        ev, meta = pcap.convert(self.cut, "lab", "lab-web")
        self.assertEqual(full_meta["warnings"], [])
        self.assertEqual(len(meta["warnings"]), 1)
        self.assertIn("cut short", meta["warnings"][0])
        # the lost last frame is a bare ACK, which NIR no longer reads at all (B1), so counts match
        self.assertEqual(meta["packets"], full_meta["packets"])
        # the last frame is a bare ACK/FIN: no event depends on it. Names and the file hash differ.
        norm = lambda e: {k: v for k, v in e.items()  # noqa: E731
                          if k not in ("caveat", "event_id", "observer", "conn_id")}
        self.assertEqual([norm(e) for e in ev], [norm(e) for e in full_ev])
        self.assertTrue(all("cut short" in e["caveat"] for e in ev))
        self.assertFalse(any("caveat" in e for e in full_ev))

    def test_edge_after_the_cut_stays_unknown_and_report_carries_the_warning(self):
        deep = _cut(self.tmp.name, 450, "deep.pcap")
        events, _ = pcap.convert(deep, "lab", "lab-web")
        path = os.path.join(self.tmp.name, "deep.jsonl")
        from nir.adapters.common import write_jsonl
        with open(path, "w") as fh:
            write_jsonl(events, fh)
        conn = store.connect(os.path.join(self.tmp.name, "c.db"))
        res = importer.import_file(conn, path)
        self.assertEqual(res.rejects, 0)
        a = analyse(conn, "lab", "lab-web")
        conn.close()
        last = {t.request_id: t for t in a.requests}["lab-005"]
        self.assertEqual(last.phases["transfer"].status, "unknown")
        self.assertEqual(last.phases["app"].status, "observed")
        self.assertEqual(len(a.caveats), 1)
        self.assertIn("evidence caveat", report.render_text(a))
        self.assertIn("Evidence caveat", report.render_markdown(a))
        self.assertIn("capture is incomplete", report.render_json(a))

    def test_cli_convert_prints_warning(self):
        out = os.path.join(self.tmp.name, "cli.jsonl")
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            rc = cli.main(["convert", "pcap", self.cut, "--branch", "lab", "--service", "lab-web",
                           "--out", out])
        self.assertEqual(rc, 0)
        self.assertIn("warning:", err.getvalue())
        with open(out) as fh:
            self.assertIn("# WARNING", fh.read())


class CaveatField(unittest.TestCase):
    EV = {"ts": "2026-01-01T00:00:00Z", "branch": "b", "service": "s", "phase": "dns", "edge": "start"}

    def test_caveat_is_optional_validated_and_changes_hash_only_when_present(self):
        from nir import schema
        plain = schema.normalise_event(dict(self.EV))
        self.assertNotIn("caveat", plain)
        with_c = schema.normalise_event(dict(self.EV, caveat="capture is incomplete"))
        self.assertEqual(with_c["caveat"], "capture is incomplete")
        self.assertNotEqual(schema.content_hash(plain), schema.content_hash(with_c))
        with self.assertRaises(schema.SchemaError):
            schema.normalise_event(dict(self.EV, caveat=""))
        with self.assertRaises(schema.SchemaError):
            schema.normalise_event(dict(self.EV, cavaet="typo"))


class RunTsharkExitStatus(unittest.TestCase):
    ROW = '[{"_source": {"layers": {"frame.number": ["1"], "frame.time_epoch": ["1.0"]}}}]'

    def _run(self, proc, warnings=None):
        def fake_run(cmd, out):
            with open(out, "w", encoding="utf-8") as fh:
                fh.write(proc.stdout)
            return proc.returncode, proc.stderr
        with mock.patch.object(pcap, "_run_to_file", side_effect=fake_run):
            return pcap.run_tshark("x.pcap", tshark="/bin/true", warnings=warnings)

    def test_streaming_reader_handles_chunk_boundaries(self):
        import io
        text = "[\n" + ",\n".join('{"_source": {"layers": {"frame.number": ["%d"]}}}' % i for i in range(50)) + "\n]\n"
        got = list(pcap._iter_json_array(io.StringIO(text), chunk=7))
        self.assertIs(got[-1], pcap._END)
        self.assertEqual([g["_source"]["layers"]["frame.number"][0] for g in got[:-1]], [str(i) for i in range(50)])
        self.assertNotIn(pcap._END, list(pcap._iter_json_array(io.StringIO(text[:-4]), chunk=7)))

    def test_status_2_cut_short_with_json_is_accepted(self):
        w = []
        rows = self._run(_fake(2, 'tshark: The file "x.pcap" appears to have been cut short in the '
                                  'middle of a packet.\n', self.ROW), w)
        self.assertEqual(len(rows), 1)
        self.assertEqual(w, ["appears to have been cut short in the middle of a packet"])

    def test_damaged_file_message_is_accepted_too(self):
        w = []
        self._run(_fake(2, 'tshark: The file "x.pcap" appears to be damaged or corrupt.\n', self.ROW), w)
        self.assertEqual(w, ["appears to be damaged or corrupt"])

    def test_status_2_without_valid_json_still_raises(self):
        with self.assertRaises(pcap.PcapError):
            self._run(_fake(2, "tshark: The file appears to have been cut short", '[{"_source'))

    def test_other_status_2_message_still_raises(self):
        with self.assertRaises(pcap.PcapError) as cm:
            self._run(_fake(2, "tshark: Some other failure\n", self.ROW))
        self.assertIn("tshark failed (2)", str(cm.exception))

    def test_newer_tshark_exit_status_14_is_accepted(self):
        w = []
        rows = self._run(_fake(14, 'tshark: The file "x.pcap" appears to have been cut short in the '
                                   'middle of a packet.\n', self.ROW), w)
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(w), 1)

    def test_usage_error_status_raises_even_if_cut_short(self):
        with self.assertRaises(pcap.PcapError):
            self._run(_fake(1, "tshark: appears to have been cut short", self.ROW))


if __name__ == "__main__":
    unittest.main()


class TextFileGivenAsCapture(unittest.TestCase):
    """Fuzz finding F6: a deeply nested JSON file given as a pcap made TShark 4.6 run past 15 s."""

    def test_json_and_xml_are_refused_before_tshark(self):
        import tempfile
        from nir.adapters import pcap
        for body in (b"[" * 100000, b'\xef\xbb\xbf {"log":1}', b"<Events></Events>"):
            with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as fh:
                fh.write(body)
            try:
                with self.assertRaises(pcap.PcapError) as cm:
                    pcap.run_tshark(fh.name, tshark="/nonexistent/tshark")
                self.assertIn("not a packet capture", str(cm.exception))
            finally:
                os.unlink(fh.name)
