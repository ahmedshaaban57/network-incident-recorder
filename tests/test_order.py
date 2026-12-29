"""Captures whose packets are not in time order (hard-test bug O1)."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import helpers  # noqa: F401  (finds the Wireshark tools when only NIR_TSHARK is set)
from nir.adapters import pcap
from tests.hard.data_public import shuffle_windows

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAPTURE = os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap")
HAVE = bool(shutil.which("tshark") and shutil.which("reordercap"))


@unittest.skipUnless(HAVE, "tshark/reordercap not installed")
class OutOfOrder(unittest.TestCase):
    def test_same_events_and_frames_point_into_the_original_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            shuf = os.path.join(tmp, "shuf.pcap")
            self.assertTrue(shuffle_windows(CAPTURE, shuf, 4, 7))
            ordered, _ = pcap.convert(CAPTURE, "lab", "web")
            events, meta = pcap.convert(shuf, "lab", "web")
            self.assertEqual(len(meta["notes"]), 1)
            self.assertIn("not in time order", meta["notes"][0])
            key = lambda e: (e["ts"], e["phase"], e["edge"], e.get("request_id"))  # noqa: E731
            self.assertEqual(sorted(map(key, events)), sorted(map(key, ordered)))
            syn = {int(l.split()[0]) for l in subprocess.run(
                ["tshark", "-n", "-r", shuf, "-Y", "tcp.flags.syn==1 && tcp.flags.ack==0", "-T", "fields",
                 "-e", "frame.number"], capture_output=True, text=True).stdout.split()}
            for e in events:
                m = re.match(r"frame (\d+) SYN(?![-\w])", e.get("detail") or "")
                if m:
                    self.assertIn(int(m.group(1)), syn, e["detail"])

    def test_ordered_file_has_no_note(self):
        _, meta = pcap.convert(CAPTURE, "lab", "web")
        self.assertEqual(meta["notes"], [])

    def test_map_frames_text(self):
        self.assertEqual(pcap._map_frames("frame 2 SYN; frames 3, 4 and frames 5-6", {2: 9, 3: 1, 4: 8, 5: 2, 6: 7}),
                         "frame 9 SYN; frames 1, 8 and frames 2-7")


if __name__ == "__main__":
    unittest.main()
