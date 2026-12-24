"""Which program made each request (schema 1.8, finding P1): packets named by Wireshark 5's own dumpcap
format, built here, plus the words shown when the program is unknown.

The rows are what TShark 5 gives for such a file; EndToEnd reads a built file with the real TShark and
needs version 5 (skipped with an older one)."""
import json
import os
import re
import struct
import tempfile
import unittest

import pcapgen
from helpers import HAVE_TSHARK, ROOT
from nir import gui, importer, programs, report, store, ui
from nir.adapters import pcap, pcap_programs, sysmon
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

CHROME, TEAMS, NGINX = ("4242", "chrome.exe"), ("77", "Teams.exe"), ("9", "nginx")


def row(src, sport, dst, dport, *found, stream="0"):
    r = {"tcp.stream": stream, "ip.src": src, "ip.dst": dst, "tcp.srcport": sport, "tcp.dstport": dport}
    return {**r, pcap_programs.KEY: found} if found else r


def both(*found, client="10.0.0.1", server="10.0.0.2", port="50000", stream="0"):
    return [row(client, port, server, "443", *found, stream=stream), row(server, "443", client, port, *found, stream=stream)]


class WhoseConnection(unittest.TestCase):
    def of(self, rows, stream="0", port="50000", **kw):
        return pcap_programs.Programs(rows, kw.pop("readable", True)).of("tcp", stream, port, **kw)

    def test_the_program_of_a_client(self):
        self.assertEqual(self.of(both(CHROME)), {"program": "chrome.exe (PID 4242)"})

    def test_one_client_talking_to_two_servers_is_still_the_client(self):
        rows = both(CHROME) + both(TEAMS, server="10.0.0.3", port="50001", stream="1")
        self.assertEqual(self.of(rows), {"program": "chrome.exe (PID 4242)"})
        self.assertEqual(self.of(rows, "1", "50001"), {"program": "Teams.exe (PID 77)"})

    def test_a_recording_made_on_the_server_does_not_blame_its_program(self):
        rows = both(NGINX) + both(NGINX, client="10.0.0.7", port="50001", stream="1")
        self.assertEqual(self.of(rows), {"program_note": "server: nginx (PID 9)"})

    def test_two_programs_on_one_computer(self):
        local = ("127.0.0.1", "50000", "127.0.0.1", "443")
        back = local[2:] + local[:2]
        self.assertEqual(self.of([row(*local, CHROME, NGINX), row(*back, NGINX, CHROME)]), {"program": "chrome.exe (PID 4242)"})
        # only one seen: it may be the one that answered
        self.assertEqual(self.of([row(*local, NGINX), row(*back, NGINX)]), {"program_note": "one end"})
        # nothing listened, so only the asking program exists
        self.assertEqual(self.of([row(*local, CHROME)], opened=False), {"program": "chrome.exe (PID 4242)"})

    def test_reasons_when_there_is_no_name(self):
        self.assertEqual(self.of(both()), {"program_note": "not recorded"})
        self.assertEqual(self.of(both(), readable=False), {"program_note": "old tshark"})
        self.assertEqual(self.of(both() + both(CHROME, port="50001", stream="1")), {"program_note": "missed"})

    def test_a_socket_shared_by_two_programs_names_both(self):
        self.assertEqual(self.of(both(CHROME, TEAMS)), {"program": "chrome.exe (PID 4242), Teams.exe (PID 77)"})

    def test_an_http3_connection(self):
        quic = {"quic.connection.number": "3", "ip.src": "10.0.0.1", "ip.dst": "10.0.0.2", "udp.srcport": "6000",
                "udp.dstport": "443", pcap_programs.KEY: (CHROME,)}
        self.assertEqual(pcap_programs.Programs([quic], True).of("quic", "3", "6000"), {"program": "chrome.exe (PID 4242)"})

    def test_packing_one_packet(self):
        shared: dict = {}
        for pids, names, want in ((["4242"], ["chrome.exe"], (CHROME,)), (["0"], None, None),
                                  (["0", "9"], ["nginx"], (NGINX,)), (["9", "4242"], ["nginx"], (("9", None), ("4242", None)))):
            layers = {"frame.process.pid": pids, **({"frame.process.name": names} if names else {})}
            pcap_programs.pack(layers, shared)
            self.assertEqual(layers.get(pcap_programs.KEY, [None])[0], want)
            self.assertNotIn("frame.process.pid", layers)

    def test_path_command_line_and_user_are_never_read(self):
        self.assertEqual([f for f in pcap.FIELDS if f.startswith("frame.process")], ["frame.process.pid", "frame.process.name"])


# ------------------------------------------------------------------ a pcapng file as Wireshark 5 writes it

def _block(kind, body):
    body += b"\0" * (-len(body) % 4)
    return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)


def _option(code, data):
    return struct.pack("<HH", code, len(data)) + data + b"\0" * (-len(data) % 4)


def process_block(pid, name, path=None, user=None):
    """Wireshark custom block (enterprise 32622), entry type 3: a process information block."""
    body = struct.pack("<I", pid) + _option(2, name) + (_option(3, path) if path else b"") \
        + (_option(7, user) if user else b"") + _option(0, b"")
    return _block(0xBAD, struct.pack("<III", 32622, 3, len(body)) + body)


def write_pcapng(path, items):
    """items: process blocks (bytes), or (epoch seconds, frame, [process IDs])."""
    with open(path, "wb") as fh:
        fh.write(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        fh.write(_block(1, struct.pack("<HHI", 1, 0, 0)))
        for item in items:
            if isinstance(item, bytes):
                fh.write(item)
                continue
            t, frame, pids = item
            us = round(t * 1e6)
            options = b"".join(_option(8, struct.pack("<II", pid, 0)) for pid in pids) + _option(0, b"") if pids else b""
            fh.write(_block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(frame), len(frame))
                            + frame + b"\0" * (-len(frame) % 4) + options))


OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


def recording(path, named=True):
    first, _, _ = pcapgen.http_flow(1000.0, 40000, response=[(1.5, OK)])
    second, _, _ = pcapgen.http_flow(1010.0, 40001, response=[(0.05, OK)])
    write_pcapng(path, [process_block(4242, b"chrome.exe", rb"C:\Users\someone\chrome.exe", b"PC\\someone")] * named
                 + [(t, f, [4242] * named) for t, f in first] + [(t, f, []) for t, f in second])


def analysed(events, folder):
    out = os.path.join(folder, "e.jsonl")
    with open(out, "w", encoding="utf-8") as fh:
        write_jsonl(events, fh)
    conn = store.connect(os.path.join(folder, "t.db"))
    try:
        res = importer.import_file(conn, out)
        assert not res.rejects, res.reject_messages
        return analyse(conn, "lab", "web")
    finally:
        conn.close()


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class EndToEnd(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.path = os.path.join(tmp.name, "named.pcapng")

    def new_enough(self):
        return int(re.search(r"(\d+)\.", pcap.tshark_version())[1]) >= 5

    def test_a_capture_with_names(self):
        if not self.new_enough():
            self.skipTest("TShark is older than 5")
        recording(self.path)
        events, _ = pcap.convert(self.path, "lab", "web")
        self.assertNotIn("someone", json.dumps(events))          # no path and no user name
        self.assertEqual(sum("program" in e for e in events), 1)  # once per request
        a = analysed(events, self.tmp)
        slow, quick = a.requests
        self.assertEqual((slow.program, slow.phases["app"].duration_ms), ("chrome.exe (PID 4242)", 1500.0))
        self.assertEqual((quick.program, quick.program_note), (None, "missed"))
        self.assertIn("The program that made this request: chrome.exe.", gui.simple_answer(a)["lines"])
        page = ui.explorer(a, slow.request_id)
        self.assertIn("chrome.exe (PID 4242)", page)
        self.assertIn("none for this connection", page)
        self.assertIn("Program: chrome.exe (PID 4242)", report.render_text(a))
        self.assertIn("Program: chrome.exe (PID 4242)", report.render_markdown(a))
        doc = json.loads(report.render_json(a))
        self.assertEqual(doc["requests"][0]["program"], "chrome.exe (PID 4242)")
        self.assertIn("reason", doc["requests"][1]["program_unknown"])

    def test_a_real_recording_of_programs_on_one_computer(self):
        if not self.new_enough():
            self.skipTest("TShark is older than 5")
        path = os.path.join(ROOT, "evidence", "lab-programs", "loopback.pcapng")
        a = analysed(pcap.convert(path, "lab", "web")[0], self.tmp)
        self.assertEqual([programs.short(t.program) if t.program else t.program_note for t in a.requests],
                         ["curl", "curl", "one end", "python3"])   # never the server that answered; wget was too quick

    def test_a_repeated_failure_lists_every_program_behind_it(self):
        events = []
        for i, name in enumerate(("chrome.exe (PID 1)", "Teams.exe (PID 2)")):
            common = dict(branch="lab", service="web", phase="tcp", request_id=f"r{i}", host="h.test", observer="pcap:x")
            events += [dict(common, ts=f"2026-12-24T09:00:0{i}Z", edge="start", server="10.0.0.2:443", program=name),
                       dict(common, ts=f"2026-12-24T09:00:0{i}.1Z", edge="end", failure="connection refused")]
        a = analysed(events, self.tmp)
        self.assertIn("chrome.exe, teams.exe", ui.explorer(a, "r0"))   # in the search text
        self.assertIn("<small>chrome.exe, Teams.exe</small>", ui.explorer(a, "r0"))
        self.assertFalse([x for x in gui.simple_answer(a)["lines"] if "program that made" in x])   # two programs, not one

    def test_dividing_the_capture_keeps_the_names(self):
        if not self.new_enough():
            self.skipTest("TShark is older than 5")
        from unittest import mock
        recording(self.path)
        whole, _ = pcap.convert(self.path, "lab", "web")
        with mock.patch.object(pcap.pcap_split, "parts_needed", return_value=3):
            self.assertEqual(pcap.convert(self.path, "lab", "web")[0], whole)

    def test_a_capture_without_names_measures_the_same(self):
        recording(self.path, named=False)
        a = analysed(pcap.convert(self.path, "lab", "web")[0], self.tmp)
        self.assertEqual({t.program_note for t in a.requests}, {"not recorded" if self.new_enough() else "old tshark"})
        self.assertEqual(a.requests[0].phases["app"].duration_ms, 1500.0)
        self.assertEqual(ui.explorer(a, None).count("class='program'"), 2)


class OtherSources(unittest.TestCase):
    def test_sysmon_names_the_program_without_its_path(self):
        path = os.path.join(ROOT, "fixtures", "sysmon", "attack_data", "sysmon_scanning_events.log")
        events, _ = sysmon.convert(path, "lab", "web")
        self.assertTrue(all(re.fullmatch(r"[^\\/]+ \(PID \d+\)", e["program"]) for e in events))

    def test_every_reason_has_words(self):
        for note in programs.REASONS:
            reason, hint = programs.why("server: nginx (PID 9)" if note == "server" else note)
            self.assertNotIn("{", reason + hint)
        self.assertIn("nginx (PID 9) answered here", programs.why("server: nginx (PID 9)")[0])

    def test_files_that_cannot_name_a_program_say_so(self):
        class E:
            program = program_note = None
        capture, har = E(), E()
        capture.observer, har.observer = "pcap:old.pcap", "har:x"
        self.assertEqual(programs.of([har]), (None, "other file"))
        self.assertEqual(programs.of([har, capture]), (None, "older version"))

    def test_short_name(self):
        self.assertEqual(programs.short("chrome.exe (PID 1), chrome.exe (PID 2), PID 3"), "chrome.exe, PID 3")


if __name__ == "__main__":
    unittest.main()
