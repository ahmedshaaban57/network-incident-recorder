"""A big capture read in parts gives exactly what one read of the whole file gives."""
import os
import struct
import tempfile
import unittest
from unittest import mock

import pcapgen as g
from helpers import HAVE_TSHARK, ROOT, tshark_that
from nir.adapters import pcap, pcap_split

E = os.path.join(ROOT, "evidence")


def convert(path, parts, keylog=None):
    real = pcap_split.split
    with mock.patch.object(pcap_split, "parts_needed", return_value=parts), \
            mock.patch.object(pcap_split, "split", side_effect=real) as used:
        out = pcap.convert(path, "b", "s", keylog=keylog)
    return out, used.call_count


def fragments(frame: bytes, first: int) -> list:
    """Cut one Ethernet/IPv4 frame into two IP fragments; `first` is a multiple of 8."""
    eth, head, body = frame[:14], frame[14:34], frame[34:]
    out = []
    for data, offset in ((body[:first], 0x2000), (body[first:], first // 8)):
        h = head[:2] + struct.pack("!H", 20 + len(data)) + head[4:6] + struct.pack("!H", offset) + head[8:10] + b"\0\0" + head[12:]
        h = h[:10] + struct.pack("!H", g._csum(h)) + h[12:]
        out.append(eth + h + data)
    return out


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class SameResult(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def same(self, path, keylog=None, parts=5):
        whole, _ = convert(path, 1, keylog)
        divided, used = convert(path, parts, keylog)
        self.assertGreaterEqual(used, 1)      # twice when the packets had to be sorted first
        self.assertEqual(divided, whole)
        self.assertTrue(whole[0])
        return whole

    def write(self, frames, name="t.pcap"):
        path = os.path.join(self.tmp, name)
        g.write_pcap(path, frames)
        return path

    def test_recorded_captures(self):
        for path, key in (("lab-h2-h3/h2.pcap", "lab-h2-h3/h2-keylog.txt"), ("lab-h2-h3/h3.pcap", "lab-h2-h3/h3-keylog.txt"),
                          ("lab-network/loss-everywhere.pcap", None), ("lab-browser-h2-h3/firefox-far.pcap", None)):
            with self.subTest(path):
                self.same(os.path.join(E, path), os.path.join(E, key) if key else None)

    def test_side_by_side_gives_what_one_read_gives(self):
        # What a capture of ordinary size goes through: four TSharks at once, all UDP in one part.
        import glob
        for path in glob.glob(os.path.join(E, "lab*", "*.pcap")):
            if "lab-network" in path and "slight-loss" not in path:   # six captures of one kind: one is enough
                continue
            keys = [k for k in (path[:-5] + "-keylog.txt", os.path.join(os.path.dirname(path), "tls-keylog.txt")) if os.path.isfile(k)]
            with self.subTest(os.path.relpath(path, E)):
                results = []
                for plan in ((1, 1, False), (4, 4, True)):
                    with mock.patch.object(pcap_split, "plan", return_value=plan):
                        results.append(pcap.convert(path, "b", "s", keylog=keys[0] if keys else None))
                self.assertEqual(*results)

    def test_a_part_that_cannot_be_read_is_an_error(self):
        path, broken = os.path.join(E, "lab-tls", "tls.pcap"), tshark_that("[]", 3, "tshark: broken")
        with mock.patch.object(pcap_split, "plan", return_value=(4, 2, True)), \
                mock.patch.object(pcap, "_run", side_effect=lambda cmd: broken), \
                self.assertRaisesRegex(pcap.PcapError, "broken"):
            pcap.convert(path, "b", "s")

    def flows(self):
        return [f for i in range(12) for f in g.http_flow(1000 + i * 0.05, sport=40000 + i,
                                                          response=[(0.2, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")])[0]]

    def test_connections_that_overlap_in_time(self):
        self.same(self.write(sorted(self.flows(), key=lambda f: f[0])))

    def test_packets_out_of_time_order(self):
        frames = self.flows()     # connection after connection, so the times jump back
        _, meta = self.same(self.write(frames))
        self.assertIn("not in time order", meta["notes"][0])

    def test_capture_that_starts_in_the_middle(self):
        """The first connection begins with a bare ACK, which only TShark's own numbering sees."""
        ack = lambda t, port: (t, g.tcp(g.CLIENT, g.SERVER, port, 80, 5, 5, g.ACK))  # noqa: E731
        frames = [ack(1.0, 39000), ack(1.1, 39001)] + sorted(self.flows(), key=lambda f: f[0])
        frames.append((5000.0, g.tcp(g.CLIENT, g.SERVER, 39001, 80, 5, 5, g.ACK | g.PSH, g.REQ)))
        self.same(self.write(frames))

    def test_ip_fragments_stay_with_their_connection(self):
        frames = []
        for t, f in sorted(self.flows(), key=lambda f: f[0]):
            frames += [(t, x) for x in fragments(f, 24)] if g.REQ in f else [(t, f)]
        self.same(self.write(frames))

    def test_cut_short(self):
        path = self.write(sorted(self.flows(), key=lambda f: f[0]))
        with open(path, "rb") as fh:
            data = fh.read()
        with open(path, "wb") as fh:
            fh.write(data[:-30])
        _, meta = self.same(path)
        self.assertTrue(meta["warnings"])

    def test_every_packet_is_in_exactly_one_part(self):
        path = os.path.join(E, "lab-h2-h3", "h2.pcap")
        parts, _ = pcap_split.split(path, self.tmp, 7)
        frames = sorted(n for p in parts for n in p.frames)
        self.assertEqual(frames, list(range(1, 183)))
        self.assertGreater(sum(1 for p in parts if p.frames), 3)

    def test_unknown_file_is_read_in_one_go(self):
        path = self.write(self.flows()[:20])
        with open(path, "r+b") as fh:
            fh.seek(20)
            fh.write(struct.pack("<I", 147))   # a private link type
        with self.assertRaises(pcap_split.CannotSplit):
            pcap_split.split(path, self.tmp, 3)
        convert(path, 3)     # no error: falls back


class FindTShark(unittest.TestCase):
    def test_wiresharks_normal_windows_folder_is_the_last_place(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch("shutil.which", return_value=None):
            with mock.patch.dict(os.environ, {"ProgramFiles": tmp}):
                os.environ.pop("NIR_TSHARK", None)
                self.assertIsNone(pcap._find_tshark())
                os.mkdir(os.path.join(tmp, "Wireshark"))
                exe = os.path.join(tmp, "Wireshark", "tshark.exe")
                open(exe, "w").close()
                self.assertEqual(pcap._find_tshark(), exe)
                os.environ["NIR_TSHARK"] = "chosen"
                self.assertEqual(pcap._find_tshark(), "chosen")


class HowManyParts(unittest.TestCase):
    def test_small_file_is_not_divided(self):
        self.assertEqual(pcap_split.parts_needed(os.path.join(E, "lab-h2-h3", "h2.pcap")), 1)
        self.assertEqual(pcap_split.plan(os.path.join(E, "lab-h2-h3", "h2.pcap")), (1, 1, False))

    def test_by_packets_and_by_bytes(self):
        path = os.path.join(E, "lab-h2-h3", "h2.pcap")    # 182 packets, 257,789 bytes
        self.assertEqual(pcap_split.parts_needed(path, part_packets=50), 4)
        self.assertEqual(pcap_split.parts_needed(path, part_bytes=100_000), 3)

    def test_how_many_at_once(self):
        path = os.path.join(E, "lab-h2-h3", "h2.pcap")
        for cores, worth_it, needed, plan in ((4, 100, 1, (4, 4, True)), (64, 100, 1, (4, 4, True)), (2, 100, 1, (2, 2, True)),
                                              (1, 100, 1, (1, 1, False)), (None, 100, 1, (1, 1, False)), (4, 1000, 1, (1, 1, False)),
                                              (4, 100, 3, (12, 4, False)), (1, 100, 3, (3, 1, False))):
            real = pcap_split.parts_needed
            with self.subTest(cores=cores, worth_it=worth_it, needed=needed), \
                    mock.patch.object(pcap_split.os, "cpu_count", return_value=cores), \
                    mock.patch.object(pcap_split, "WORTH_IT", worth_it), \
                    mock.patch.object(pcap_split, "parts_needed", side_effect=lambda p, **k: real(p, **k) if k else needed):
                self.assertEqual(pcap_split.plan(path), plan)

    def test_udp_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.pcap")
            tcp = [(i, g.tcp(g.CLIENT, g.SERVER, 40000 + i, 80, 5, 5, g.ACK | g.PSH, g.REQ)) for i in range(20)]
            udp = [(20 + i, g.udp(g.CLIENT, g.SERVER, 50000 + i, 443, b"x" * 30)) for i in range(20)]
            g.write_pcap(path, tcp + udp)
            parts, _ = pcap_split.split(path, tmp, 4, True)
            self.assertLess(set(range(21, 41)), set(parts[0].frames) | {0})
            self.assertGreater(sum(1 for p in parts if p.frames), 2)
            g.write_pcap(path, tcp + [(50 + i, f) for i, f in enumerate(fragments(tcp[0][1], 24))])
            with self.assertRaises(pcap_split.CannotSplit):
                pcap_split.split(path, tmp, 4, True)
            self.assertEqual(sum(len(p.frames) for p in pcap_split.split(path, tmp, 4)[0]), 22)


if __name__ == "__main__":
    unittest.main()
