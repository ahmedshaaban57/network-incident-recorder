"""Sysmon Event 3 (network connection) and Event 22 (DNS query) importer.

Real data: three small files from splunk/attack_data (fixtures/sysmon/attack_data/SOURCES.md).
Format and join cases that those files do not cover are built here from the same XML shape and
are labelled synthetic.
"""
import json
import os
import re
import subprocess
import tempfile
import unittest
from contextlib import closing

from helpers import ROOT
from nir import importer, ingest, store
from nir.adapters import sysmon
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

AD = os.path.join(ROOT, "fixtures", "sysmon", "attack_data")
SCAN = os.path.join(AD, "sysmon_scanning_events.log")
DNS = os.path.join(AD, "vbc_dns_query.log")
NOT_SYSMON = os.path.join(AD, "snapattack_windows.log")

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
PG = "{95e246de-abf0-68ca-cc06-000000006503}"


def xml_event(eid, rid, utc, data, created=None, computer="pc1"):
    created = created or utc.replace(" ", "T") + "000Z"
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (f"<Event xmlns='{NS}'><System><Provider Name='Microsoft-Windows-Sysmon' "
            f"Guid='{{5770385f-c22a-43e0-bf4c-06f5698ffbd9}}'/><EventID>{eid}</EventID>"
            f"<TimeCreated SystemTime='{created}'/><EventRecordID>{rid}</EventRecordID>"
            f"<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{computer}</Computer>"
            f"</System><EventData><Data Name='RuleName'>-</Data><Data Name='UtcTime'>{utc}</Data>{fields}</EventData></Event>")


def dns(rid, utc, name, results, pg=PG, status=0, created=None):
    return (22, rid, utc, {"ProcessGuid": pg, "ProcessId": "4232", "QueryName": name, "QueryStatus": status,
                           "QueryResults": results, "Image": r"C:\Program Files\app\app.exe"}, created)


def conn(rid, utc, dst_ip, dst_name, pg=PG, sport=50000, proto="tcp", initiated="true"):
    return (3, rid, utc, {"ProcessGuid": pg, "ProcessId": "4232", "Image": r"C:\Program Files\app\app.exe",
                          "Protocol": proto, "Initiated": initiated, "SourceIp": "192.168.1.76",
                          "SourcePort": sport, "DestinationIp": dst_ip, "DestinationHostname": dst_name,
                          "DestinationPort": 443}, None)


# Synthetic scenario: app.exe looks up example.com, connects to it, connects again (cache, no new
# lookup), then looks up cdn.example.net (answer 203.0.113.9) and connects to the bare IP. Another
# process connects to example.com without a lookup of its own.
SCENARIO = [
    dns(10, "2026-12-16 09:00:00.100", "example.com", "::ffff:93.184.215.14;"),
    conn(11, "2026-12-16 09:00:00.180", "93.184.215.14", "example.com", sport=50001),
    conn(12, "2026-12-16 09:00:05.000", "93.184.215.14", "example.com", sport=50002),
    dns(13, "2026-12-16 09:00:06.000", "cdn.example.net", "203.0.113.9;"),
    conn(14, "2026-12-16 09:00:06.050", "203.0.113.9", "-", sport=50003),
    conn(15, "2026-12-16 09:00:06.060", "93.184.215.14", "example.com", pg="{11111111-0000-0000-0000-000000000001}"),
    dns(16, "2026-12-16 09:00:07.000", "nosuch.invalid", "-", status=9003),
    conn(17, "2026-12-16 09:00:08.000", "192.168.1.1", "-", proto="udp"),
    conn(18, "2026-12-16 09:00:09.000", "192.168.1.76", "-", initiated="false"),
]


def write(tmp, name, text, encoding="utf-8"):
    p = os.path.join(tmp, name)
    with open(p, "w", encoding=encoding, newline="") as fh:
        fh.write(text)
    return p


def scenario_xml():
    return "\n".join(xml_event(*e) for e in SCENARIO) + "\n"


def evtx_dump_json(e):
    eid, rid, utc, data, created = e
    return {"Event": {"#attributes": {"xmlns": NS},
                      "System": {"Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
                                 "EventID": eid, "EventRecordID": rid, "Computer": "pc1",
                                 "TimeCreated": {"#attributes": {"SystemTime": utc.replace(" ", "T") + "000Z"}}},
                      "EventData": dict({"RuleName": "-", "UtcTime": utc}, **{k: str(v) for k, v in data.items()})}}


def winlogbeat_json(e):
    eid, rid, utc, data, created = e
    return {"@timestamp": utc.replace(" ", "T") + "Z",
            "winlog": {"provider_name": "Microsoft-Windows-Sysmon", "event_id": str(eid), "record_id": rid,
                       "computer_name": "pc1",
                       "event_data": dict({"RuleName": "-", "UtcTime": utc}, **{k: str(v) for k, v in data.items()})}}


def powershell_json(e):
    eid, rid, utc, data, created = e
    msg = "Network connection detected:\r\n" if eid == 3 else "Dns query:\r\n"
    msg += "RuleName: -\r\nUtcTime: " + utc + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in data.items())
    return {"Id": eid, "ProviderName": "Microsoft-Windows-Sysmon", "RecordId": rid, "MachineName": "pc1",
            "TimeCreated": "/Date(0)/", "Message": msg, "Properties": [{"Value": "-"}]}


def flat_json(e):
    eid, rid, utc, data, created = e
    return dict({"EventID": eid, "SourceName": "Microsoft-Windows-Sysmon", "RecordNumber": rid,
                 "Computer": "pc1", "UtcTime": utc}, **{k: str(v) for k, v in data.items()})


def key(events):
    return sorted((e["ts"], e["phase"], e["edge"], e["event_id"], e.get("host"), e.get("request_id"))
                  for e in events)


class AttackDataSamples(unittest.TestCase):
    def test_event3_sample(self):
        events, meta = sysmon.convert(SCAN, "lab", "sysmon")
        with open(SCAN, encoding="utf-8") as fh:
            text = fh.read()
        n = len(re.findall(r"<EventID>3</EventID>", text))
        self.assertEqual(n, 64)
        self.assertEqual((meta["format"], meta["event3"], meta["event22"], meta["other"]), ("xml", 64, 0, 0))
        self.assertEqual(len(events), 64)
        self.assertTrue(all(e["phase"] == "tcp" and e["edge"] == "end" for e in events))
        self.assertEqual(len({e["event_id"] for e in events}), 64)
        self.assertEqual(len({e["request_id"] for e in events}), 64)
        # Each time is the record's UtcTime, exactly (milliseconds, UTC).
        utc = dict(re.findall(r"<EventRecordID>(\d+)</EventRecordID>.*?<Data Name='UtcTime'>([^<]+)<", text))
        for e in events:
            rid = e["event_id"].rsplit(":", 1)[1]
            self.assertEqual(e["ts"], utc[rid].replace(" ", "T") + "000Z")
        first = min(events, key=lambda e: e["ts"])
        self.assertEqual(first["host"], "local_dc_18.attackrange.local")
        self.assertIn("powershell.exe", first["detail"])
        self.assertIn("10.2.4.80:9389", first["detail"])
        self.assertIn("no SYN time", first["detail"])
        self.assertTrue(first["detail"].startswith("Sysmon Event 3"))

    def test_event22_sample(self):
        events, meta = sysmon.convert(DNS, "lab", "sysmon")
        self.assertEqual((meta["event3"], meta["event22"], meta["joined_dns"]), (0, 8, 0))
        self.assertTrue(all(e["phase"] == "dns" and e["edge"] == "end" and e.get("request_id") is None
                            for e in events))
        status = sorted(re.search(r"status (\d+)", e["detail"]).group(1) for e in events)
        self.assertEqual(status, ["0"] * 4 + ["123"] * 4)
        self.assertTrue(any("invalid name syntax" in e["detail"] for e in events))
        self.assertTrue(any("electrico.co.zw" == e["host"] and "176.32.230.3" in e["detail"] for e in events))

    def test_non_sysmon_file(self):
        with open(NOT_SYSMON, "rb") as fh:
            self.assertIsNone(sysmon.sniff(fh.read()))
        self.assertIsNone(ingest.detect(NOT_SYSMON))
        events, meta = sysmon.convert(NOT_SYSMON, "lab", "sysmon")
        self.assertEqual((events, meta["other"]), ([], 1))

    def test_nir_add_and_timeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "s.db")
            with closing(store.connect(db)) as c:
                files = [(os.path.basename(p), p) for p in (SCAN, DNS, NOT_SYSMON)]
                items = {i.name: i for i in ingest.add_files(c, db, files, "lab", "sysmon")}
                self.assertEqual(items["sysmon_scanning_events.log"].kind, "sysmon")
                self.assertEqual(items["sysmon_scanning_events.log"].events, 64)
                self.assertEqual(items["vbc_dns_query.log"].events, 8)
                self.assertEqual(items["snapattack_windows.log"].kind, "ignored")
                self.assertFalse(any(i.error or i.rejects for i in items.values()))
                again = ingest.add_files(c, db, files[:1], "lab", "sysmon")
                self.assertIn("already imported", again[0].note)
                a = analyse(c, "lab", "sysmon")
                self.assertEqual(len(a.requests), 64)
                for t in a.requests:  # single edges: durations stay unknown, never estimated
                    self.assertNotEqual(t.phases["tcp"].status, "observed")


class Scenario(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def convert_text(self, name, text, encoding="utf-8"):
        return sysmon.convert(write(self.tmp.name, name, text, encoding), "lab", "web")

    def test_joins(self):
        events, meta = self.convert_text("s.xml", scenario_xml())
        by = {e["event_id"]: e for e in events}
        self.assertEqual((meta["event3"], meta["event22"], meta["udp"], meta["inbound"]), (6, 3, 1, 1))
        self.assertEqual(meta["joined_dns"], 2)
        # lookup 10 -> first connection 11, by name
        self.assertEqual(by["sysmon:pc1:10"]["request_id"], "sysmon:pc1#11")
        self.assertIn("joined by name", by["sysmon:pc1:10"]["correlation"])
        # lookup 13 -> connection 14 to the bare IP, by answer IP
        self.assertEqual(by["sysmon:pc1:13"]["request_id"], "sysmon:pc1#14")
        self.assertIn("joined by answer IP", by["sysmon:pc1:13"]["correlation"])
        self.assertEqual(by["sysmon:pc1:14"]["host"], "203.0.113.9")
        # second connection (12) and another process (15) get no lookup; NXDOMAIN stays unjoined
        dns_rids = {e.get("request_id") for e in events if e["phase"] == "dns"}
        self.assertNotIn("sysmon:pc1#12", dns_rids)
        self.assertNotIn("sysmon:pc1#15", dns_rids)
        self.assertIsNone(by["sysmon:pc1:16"].get("request_id"))
        self.assertIn("NXDOMAIN", by["sysmon:pc1:16"]["detail"])
        # UDP (17) and inbound (18) are counted, not converted
        self.assertNotIn("sysmon:pc1:17", by)
        self.assertNotIn("sysmon:pc1:18", by)
        self.assertEqual(sum(e["phase"] == "tcp" for e in events), 4)

    def test_timeline_shows_edges_without_estimates(self):
        events, _ = self.convert_text("s.xml", scenario_xml())
        p = os.path.join(self.tmp.name, "s.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            write_jsonl(events, fh)
        with closing(store.connect(os.path.join(self.tmp.name, "t.db"))) as c:
            res = importer.import_file(c, p)
            self.assertEqual((res.events, res.rejects), (len(events), 0))
            t = {r.request_id: r for r in analyse(c, "lab", "web").requests}
            self.assertEqual(len(t), 4)
            r = t["sysmon:pc1#11"]
            self.assertEqual(r.phases["dns"].status, "unknown")
            self.assertEqual(r.phases["tcp"].status, "unknown")

    def test_formats_give_the_same_events(self):
        want = key(self.convert_text("a.xml", scenario_xml())[0])
        wrapped = "<?xml version='1.0' encoding='UTF-16'?>\r\n<Events>" + "".join(
            xml_event(*e) for e in SCENARIO) + "</Events>"
        variants = {
            "event-viewer-utf16.xml": (wrapped, "utf-16"),
            "evtx_dump.jsonl": ("\n".join(json.dumps(evtx_dump_json(e)) for e in SCENARIO), "utf-8"),
            "winlogbeat.ndjson": ("\n".join(json.dumps(winlogbeat_json(e)) for e in SCENARIO), "utf-8"),
            "powershell.json": (json.dumps([powershell_json(e) for e in SCENARIO], indent=2), "utf-8-sig"),
            "flat.json": (json.dumps([flat_json(e) for e in SCENARIO]), "utf-8"),
        }
        for name, (text, enc) in variants.items():
            with self.subTest(name):
                p = write(self.tmp.name, name, text, enc)
                self.assertEqual(ingest.detect(p), "sysmon")
                events, meta = sysmon.convert(p, "lab", "web")
                self.assertEqual(key(events), want)
                self.assertEqual(meta["joined_dns"], 2)

    def test_late_record_is_flagged(self):
        e = dns(20, "2021-02-09 13:18:05.847", "www.rte.ie", "1.2.3.4;", created="2021-02-09T13:18:20.1670482Z")
        events, _ = self.convert_text("late.xml", xml_event(*e))
        self.assertEqual(events[0]["ts"], "2021-02-09T13:18:05.847000Z")
        self.assertIn("+14.320 s after UtcTime", events[0]["detail"])
        self.assertIn("check this time", events[0]["detail"])

    def test_bad_records_are_reported_not_dropped(self):
        text = scenario_xml() + "<Event xmlns='x'><System><EventID>3</Event>\n"
        events, meta = self.convert_text("bad.xml", text)
        self.assertEqual(meta["unreadable"], 1)
        self.assertTrue(any("XML parse error" in n for n in meta["notes"]))
        self.assertEqual(len(events), 7)

    def test_doctype_rejected(self):
        with self.assertRaises(sysmon.SysmonError):
            self.convert_text("x.xml", "<!DOCTYPE x [<!ENTITY a 'b'>]>" + scenario_xml())

    def test_cli_convert(self):
        from nir import cli
        p = write(self.tmp.name, "s.xml", scenario_xml())
        out = os.path.join(self.tmp.name, "o.jsonl")
        self.assertEqual(cli.main(["convert", "sysmon", p, "--branch", "lab", "--service", "web", "--out", out]), 0)
        with open(out, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        self.assertTrue(lines[0].startswith("# converted by nir from Sysmon export s.xml"))
        self.assertEqual(len([l for l in lines if l.startswith("{")]), 7)


class Evtx(unittest.TestCase):
    def test_evtx_magic_detected(self):
        self.assertEqual(sysmon.sniff(b"ElfFile\x00" + b"\x00" * 100), "evtx")

    @unittest.skipIf(os.name == "nt", "Windows reads EVTX with wevtutil")
    def test_evtx_off_windows_explains(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "x.evtx")
            with open(p, "wb") as fh:
                fh.write(b"ElfFile\x00" + b"\x00" * 4088)
            with self.assertRaises(sysmon.SysmonError) as cm:
                sysmon.convert(p, "lab", "web")
            self.assertIn("wevtutil qe", str(cm.exception))

    @unittest.skipUnless(os.name == "nt", "needs Windows wevtutil")
    def test_evtx_on_windows(self):
        # A real EVTX written by Windows itself (no Sysmon on the CI runner, so 0 Sysmon events).
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "app.evtx")
            subprocess.run(["wevtutil", "epl", "Application", p, "/q:*[System[(EventRecordID<=20)]]"], check=True)
            with open(p, "rb") as fh:
                self.assertEqual(sysmon.sniff(fh.read(4096)), "evtx")
            events, meta = sysmon.convert(p, "lab", "web")
            self.assertEqual(meta["format"], "evtx (via wevtutil)")
            self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
