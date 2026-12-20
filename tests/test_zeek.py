"""Zeek 9.0.2 importer tests, checked against REA evidence (findings Z1-Z5).

Upstream side: Zeek 9.0.2 (official image zeek/zeek@sha256:72ce114e..., tools/fetch_zeek.sh)
ran over evidence/compare/compare.pcap and evidence/lab/capture.pcap under REA
capture_process_scenario (call 13). REA recorded the SHA-256 of every log it wrote, so the
first test proves the logs in evidence/zeek/ are exactly those. Ground truth on the wire comes
from REA's TShark view of the same capture (calls 10, 14, 15, 18). Our side is nir's own Zeek
converter. The tools' own clocks (k6, curl) are the independent check.
"""
import hashlib
import json
import os
import tempfile
import unittest
from decimal import Decimal

from helpers import HAVE_TSHARK, ROOT, by_frame, rea_packets
from nir import importer, store
from nir.adapters import pcap, zeek
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

Z = os.path.join(ROOT, "evidence", "zeek")
CMP_TSV = os.path.join(Z, "compare")              # default policy, TSV
CMP_RID = os.path.join(Z, "compare-rid-json")     # + nir-request-id.zeek site policy, JSON
LAB_TSV = os.path.join(Z, "lab")


def rea_result(name):
    with open(os.path.join(ROOT, "docs", "evidence", "rea-7.1.0", name)) as fh:
        d = json.load(fh)
    assert d["server_info"]["version"] == "7.1.0"
    res = [m["msg"] for m in d["transcript"] if m["dir"] == "server->client"][-1]["result"]
    return res.get("structuredContent") or json.loads(res["content"][0]["text"])


def analysed(tmp, name, *event_lists):
    conn = store.connect(os.path.join(tmp, name + ".db"))
    for i, evs in enumerate(event_lists):
        p = os.path.join(tmp, f"{name}-{i}.jsonl")
        with open(p, "w") as fh:
            write_jsonl(evs, fh)
        importer.import_file(conn, p)
    a = analyse(conn, "z", "s")
    conn.close()
    return a, {t.request_id: t for t in a.requests}


def ms(t, phase):
    p = t.phases[phase]
    assert p.status == "observed", (t.request_id, phase, p.status, p.reason)
    return p.duration_ms


class ZeekRunUnderRea(unittest.TestCase):
    def test_logs_are_exactly_the_ones_rea_saw_zeek_write(self):
        nr = rea_result("13-capture_process_scenario-zeek.json")["normalized_result"]
        self.assertEqual(nr["exit"]["code"], 0)
        seen = {f["path"].split(":", 1)[1]: f["sha256"] for f in nr["files_after"] if f["type"] == "file"}
        for d in ("compare", "lab", "compare-rid-json"):
            for log in ("conn.log", "dns.log", "http.log"):
                with open(os.path.join(Z, d, log), "rb") as fh:
                    self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), seen[f"{d}/{log}"], f"{d}/{log}")

    def test_pinned_zeek_build(self):
        for d in ("compare", "lab", "compare-rid-json"):
            with open(os.path.join(Z, d, "zeek-run.json")) as fh:
                run = json.load(fh)
            self.assertEqual(run["zeek"], "9.0.2")
            self.assertIn("sha256:72ce114e08861889004732ca3f65744eb9b5b6ac69940e9633c58a496eb0f320", run["image"])
        with open(os.path.join(CMP_TSV, "zeek-run.json")) as fh:
            want = json.load(fh)["pcap_sha256"]
        with open(os.path.join(ROOT, "evidence", "compare", "compare.pcap"), "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), want)


class Parsing(unittest.TestCase):
    def test_tsv_and_json_logs_of_the_same_capture_give_the_same_dns_rows(self):
        # JSON writes intervals at full double precision, TSV at microseconds: compare at 1 us.
        us = lambda v: Decimal(str(v)).quantize(Decimal("0.000001"))
        key = lambda r: (us(r["ts"]), int(r["trans_id"]), r["query"],
                         None if r.get("rtt") is None else us(r["rtt"]))
        tsv = sorted(key(r) for r in zeek.read_log(os.path.join(CMP_TSV, "dns.log")))
        js = sorted(key(r) for r in zeek.read_log(os.path.join(CMP_RID, "dns.log")))
        self.assertEqual(tsv, js)
        self.assertEqual(len(tsv), 18)

    def test_unset_and_empty_fields(self):
        rows = zeek.read_log(os.path.join(CMP_TSV, "dns.log"))
        unanswered = [r for r in rows if r["rcode"] is None]
        self.assertEqual(len(unanswered), 3)
        self.assertTrue(all(r["rtt"] is None and r["answers"] is None for r in unanswered))


class Z1SameIdRetransmission(unittest.TestCase):
    """Zeek writes a second dns.log row for a same-id retransmission: same uid and trans_id,
    no rtt and no rcode. It looks like a failed query but is not one."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.a, cls.req = analysed(cls.tmp.name, "z1", zeek.convert(CMP_RID, "z", "s")[0])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_rea_wire_view(self):
        f = by_frame(rea_packets("14-inspect_packet_capture-compare-dns-rcode.json"))
        self.assertEqual(f[143]["dns.id"], f[144]["dns.id"])
        self.assertEqual(f[144]["dns.retransmission"], "True")
        self.assertEqual(f[145]["dns.response_to"], "143")
        self.assertEqual(Decimal(f[145]["dns.time"]), Decimal("1.001608"))
        rows = [r for r in zeek.read_log(os.path.join(CMP_TSV, "dns.log")) if r["query"] == "drop-first-curl.lab.test"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["uid"], rows[1]["uid"])
        self.assertEqual(rows[0]["trans_id"], rows[1]["trans_id"])
        answered = [r for r in rows if r["rtt"]][0]
        phantom = [r for r in rows if not r["rtt"]][0]
        self.assertEqual(Decimal(answered["rtt"]), Decimal(f[145]["dns.time"]))       # agrees with TShark (T1)
        self.assertEqual(Decimal(phantom["ts"]), Decimal(f[144]["frame.time_epoch"]))  # the retransmission
        self.assertIsNone(phantom["rcode"])

    def test_measured_from_first_query_and_not_ambiguous(self):
        self.assertAlmostEqual(ms(self.req["curl-003"], "dns"), 1001.608, places=3)

    def test_curl_own_clock_agrees(self):
        with open(os.path.join(ROOT, "evidence", "compare", "curl-003.json")) as fh:
            curl = json.load(fh)
        self.assertLess(abs(ms(self.req["curl-003"], "dns") - curl["time_namelookup"] * 1000), 5)

    def test_lab_capture_shows_the_same(self):
        rows = [r for r in zeek.read_log(os.path.join(LAB_TSV, "dns.log")) if r["query"] == "drop-first.lab.test"]
        self.assertEqual([r["rtt"] for r in rows], ["1.001870", None])
        f = by_frame(rea_packets("05-inspect_packet_capture-dns.json"))
        self.assertEqual(Decimal(rows[1]["ts"]), Decimal(f[30]["frame.time_epoch"]))
        _, req = analysed(self.tmp.name, "lab", zeek.convert(LAB_TSV, "z", "s")[0])
        drop = [t for t in req.values() if t.events[0].host == "drop-first.lab.test"][0]
        self.assertAlmostEqual(ms(drop, "dns"), 1001.870, places=3)


class Z2NewIdRetry(unittest.TestCase):
    """Go resolvers retry with a new id and port: the first query is its own unanswered row
    (own uid, S0), and the retry's rtt covers only the retry (like TShark T3)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.a, cls.req = analysed(cls.tmp.name, "z2", zeek.convert(CMP_RID, "z", "s")[0])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_zeek_rtt_alone_misses_the_lost_query(self):
        f = by_frame(rea_packets("14-inspect_packet_capture-compare-dns-rcode.json"))
        rows = [r for r in zeek.read_log(os.path.join(CMP_TSV, "dns.log"))
                if r["query"] == "drop-first-k6.lab.test" and r["qtype_name"] == "A"]
        self.assertEqual(len({r["uid"] for r in rows}), 2)
        retry = [r for r in rows if r["rtt"]][0]
        self.assertEqual(Decimal(retry["rtt"]), Decimal(f[31]["dns.time"]))   # 0.000396, per transaction
        conns = {c["uid"]: c for c in zeek.read_log(os.path.join(CMP_TSV, "conn.log"))}
        lost = [r for r in rows if not r["rtt"]][0]
        self.assertEqual(conns[lost["uid"]]["conn_state"], "S0")

    def test_nir_measures_from_first_attempt(self):
        self.assertGreater(ms(self.req["k6-003"], "dns"), 1000)

    def test_k6_own_clock_agrees(self):
        with open(os.path.join(ROOT, "evidence", "compare", "k6-out.json")) as fh:
            blocked = [json.loads(l) for l in fh if '"http_req_blocked"' in l and '"Point"' in l]
        b = [p["data"]["value"] for p in blocked if p["data"]["tags"].get("request_id") == "k6-003"][0]
        self.assertLess(abs(ms(self.req["k6-003"], "dns") - b), 5)

    def test_blackbox_retry_too(self):
        bbe = [t for t in self.req.values() if t.events[0].host == "drop-first-bbe.lab.test"][0]
        self.assertGreater(ms(bbe, "dns"), 1000)


class Z3EmptyAnswer(unittest.TestCase):
    """A NOERROR reply with zero answer records (empty AAAA) has rtt unset and rejected=T in
    dns.log although the reply arrived. nir takes the reply time from conn.log."""

    def test_rea_shows_a_reply_with_no_answers(self):
        f = by_frame(rea_packets("14-inspect_packet_capture-compare-dns-rcode.json"))
        self.assertEqual((f[3]["dns.qry.type"], f[3]["dns.flags.rcode"], f[3]["dns.count.answers"]), ("28", "0", "0"))
        self.assertEqual(f[3]["dns.response_to"], "1")
        row = [r for r in zeek.read_log(os.path.join(CMP_TSV, "dns.log"))
               if r["query"] == "slow-dns-k6.lab.test" and r["qtype_name"] == "AAAA"][0]
        self.assertIsNone(row["rtt"])
        self.assertEqual((row["rcode_name"], row["rejected"]), ("NOERROR", "T"))

    def test_reply_time_from_conn_log_matches_the_wire(self):
        f = by_frame(rea_packets("14-inspect_packet_capture-compare-dns-rcode.json"))
        logs = {n: zeek.read_log(os.path.join(CMP_TSV, f"{n}.log")) for n in ("conn", "dns")}
        txs = zeek.dns_transactions(logs["dns"], {c["uid"]: c for c in logs["conn"]})
        aaaa = [t for t in txs if t["name"] == "slow-dns-k6.lab.test" and t["qtype"] == "AAAA"][0]
        self.assertEqual(aaaa["ats"], Decimal(f[3]["frame.time_epoch"].rstrip("0")))
        self.assertIn("Z3", aaaa["how"])

    def test_without_conn_log_the_lookup_end_is_unknown_not_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            for n in ("dns", "http"):
                with open(os.path.join(CMP_RID, f"{n}.log")) as src, open(os.path.join(tmp, f"{n}.log"), "w") as dst:
                    dst.write(src.read())
            evs = zeek.convert(tmp, "z", "s")[0]
            _, req = analysed(tmp, "noconn", evs)
            self.assertEqual(req["k6-001"].phases["dns"].status, "unknown")
            self.assertEqual(req["curl-001"].phases["dns"].status, "observed")   # A only, rtt present


class Z4WireTimesAndReuse(unittest.TestCase):
    """conn.log ts is the SYN; http.log ts is the request frame; the site-policy reply fields
    are the first response payload frame and the frame that completes the response."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.a, cls.req = analysed(cls.tmp.name, "z4", zeek.convert(CMP_RID, "z", "s")[0])
        cls.syn_http = rea_packets("15-inspect_packet_capture-compare-syn-http.json")
        cls.payload = rea_packets("18-inspect_packet_capture-compare-server-payload.json")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_http_ts_is_the_request_frame(self):
        req_frames = sorted(Decimal(p["frame.time_epoch"]) for p in self.syn_http if p.get("http.request.uri"))
        http = sorted(Decimal(str(r["ts"])) for r in zeek.read_log(os.path.join(CMP_TSV, "http.log")))
        self.assertEqual(http, req_frames)

    def test_conn_ts_is_the_syn(self):
        syns = sorted(Decimal(p["frame.time_epoch"]) for p in self.syn_http
                      if p.get("tcp.flags.syn") in ("True", "1") and p.get("tcp.srcport") != "8080")
        conns = sorted(Decimal(c["ts"]) for c in zeek.read_log(os.path.join(CMP_TSV, "conn.log")) if c["proto"] == "tcp")
        self.assertEqual(conns, syns)

    def test_site_policy_reply_times_are_first_and_last_response_frames(self):
        streams = {}
        for p in self.payload:
            streams.setdefault(p["tcp.stream"], []).append(p)
        first_bytes, completes = [], []
        for pkts in streams.values():
            pending = None
            for p in pkts:
                if pending is None:
                    pending = Decimal(p["frame.time_epoch"])
                if p.get("http.response.code"):
                    first_bytes.append(pending)
                    completes.append(Decimal(p["frame.time_epoch"]))
                    pending = None
        rows = zeek.read_log(os.path.join(CMP_RID, "http.log"))
        self.assertEqual(sorted(r["nir_reply_ts"] for r in rows), sorted(first_bytes))
        self.assertEqual(sorted(r["nir_reply_done_ts"] for r in rows), sorted(completes))

    def test_body_stall_on_reused_connection_agrees_with_tshark_T2(self):
        self.assertGreater(ms(self.req["k6-005"], "transfer"), 40)
        self.assertLess(ms(self.req["k6-005"], "app"), 110)

    def test_reused_connection_is_skipped(self):
        for rid in ("k6-005", "curl-005"):
            self.assertEqual(self.req[rid].phases["tcp"].status, "not performed")
            self.assertEqual(self.req[rid].phases["dns"].status, "not performed")

    def test_default_logs_leave_tcp_end_and_app_unknown(self):
        _, req = analysed(self.tmp.name, "default", zeek.convert(CMP_TSV, "z", "s")[0])
        t = [t for t in req.values() if t.events[0].host == "slow-dns-k6.lab.test"][0]
        self.assertTrue(t.request_id.startswith("zeek:C") and t.request_id.endswith("#1"))
        self.assertEqual(t.phases["tcp"].status, "unknown")
        self.assertEqual(t.phases["app"].status, "unknown")
        self.assertEqual(t.delay_phase, "dns")
        self.assertIn("no request_id column", t.events[-1].correlation or "")


class Z5ConnDurationIsNotRequestTime(unittest.TestCase):
    def test_keepalive_conn_duration_dwarfs_the_request(self):
        rows = zeek.read_log(os.path.join(CMP_RID, "http.log"))
        uid = [r["uid"] for r in rows if r.get("request_id") == "k6-001"][0]
        conn = [c for c in zeek.read_log(os.path.join(CMP_RID, "conn.log")) if c["uid"] == uid][0]
        self.assertGreater(conn["duration"], 2)                     # k6 keeps the connection open
        f = by_frame(rea_packets("15-inspect_packet_capture-compare-syn-http.json"))
        self.assertEqual(Decimal(f[12]["http.time"]), Decimal("0.002370"))
        with tempfile.TemporaryDirectory() as tmp:
            _, req = analysed(tmp, "z5", zeek.convert(CMP_RID, "z", "s")[0])
        t = req["k6-001"]
        self.assertLess(ms(t, "app") + ms(t, "transfer"), 10)
        self.assertAlmostEqual(ms(t, "app") + ms(t, "transfer"), 2.370, places=3)


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class AgreementWithPcap(unittest.TestCase):
    def test_zeek_and_pcap_agree_on_every_shared_phase(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, req = analysed(tmp, "agree",
                              pcap.convert(os.path.join(ROOT, "evidence", "compare", "compare.pcap"), "z", "s")[0],
                              zeek.convert(CMP_RID, "z", "s")[0])
        checked = 0
        for rid in ("k6-001", "k6-002", "k6-003", "k6-004", "curl-001", "curl-002", "curl-003", "curl-004"):
            for ph in ("dns", "app", "transfer"):
                p = req[rid].phases[ph]
                self.assertEqual(p.disagreement, "", (rid, ph))
                self.assertTrue(any(o.observer.startswith("zeek:") for o in p.others) or p.observer.startswith("zeek:"),
                                (rid, ph))
                checked += 1
        self.assertEqual(checked, 24)
        off = [o for o in a.clock_offsets if "zeek" in str(o)]
        self.assertTrue(off)
