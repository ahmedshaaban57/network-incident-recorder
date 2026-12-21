"""OpenTelemetry traces (OTLP/JSON): Go SDK v1.48.0, contrib otelhttp + otelhttptrace v0.73.0.

REA side (real REA 7.1.0 calls, docs/evidence/rea-7.1.0/):
  28 capture_process_scenario ran lab/run_otel_capture.sh (exit 0) and recorded evidence/lab-otel/.
  29 inspect_go_binary read the lab client's embedded module list (go1.26.0, otel v1.48.0,
     otelhttp/otelhttptrace v0.73.0, proto/otlp v1.11.0).
  30/31 inspect_packet_capture: DNS, SYNs and HTTP (with the Traceparent header) in otel.pcap.
Independent side: the wire, through nir's own pcap converter.
"""
import json
import os
import tempfile
import unittest
from contextlib import closing

from helpers import HAVE_TSHARK, ROOT, rea_packets
from nir import importer, ingest, store
from nir.adapters import otel, pcap
from nir.adapters.common import write_jsonl
from nir.timeline import analyse

LAB = os.path.join(ROOT, "evidence", "lab-otel")
TRACES = os.path.join(LAB, "otel-traces.jsonl")
PCAP = os.path.join(LAB, "otel.pcap")


def wire_trace_ids():
    out = []
    for p in rea_packets("31-inspect_packet_capture-otel-tcp-http.json"):
        for line in p.get("http.request.line") or []:
            if line.lower().startswith("traceparent:"):
                out.append(line.split(":", 1)[1].strip().split("-")[1])
    return out


def analyse_batches(tmp, batches):
    with closing(store.connect(os.path.join(tmp, "o.db"))) as conn:
        for i, evs in enumerate(batches):
            p = os.path.join(tmp, f"b{i}.jsonl")
            with open(p, "w", encoding="utf-8") as fh:
                write_jsonl(evs, fh)
            importer.import_file(conn, p)
        return {t.request_id: t for t in analyse(conn, "lab", "otel").requests}


class OtelImport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events, cls.meta = otel.convert(TRACES, "lab", "otel")
        cls.ids = wire_trace_ids()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_request_ids_are_the_trace_ids_on_the_wire(self):
        self.assertEqual(len(self.ids), 6)
        rids = {e["request_id"] for e in self.events}
        self.assertEqual(rids, set(self.ids))
        self.assertEqual(self.meta["requests"], 6)
        self.assertEqual(self.meta["server_spans"], 6)

    def test_delay_phases_from_otel_alone(self):
        t = analyse_batches(self.tmp.name, [self.events])
        slow_dns, slow_app, drop_first = self.ids[1], self.ids[2], self.ids[3]
        self.assertEqual(t[slow_dns].delay_phase, "dns")
        self.assertEqual(t[slow_app].delay_phase, "app")
        # The Go resolver's retry with a new id (T3) is inside the http.dns span.
        self.assertEqual(t[drop_first].delay_phase, "dns")
        self.assertGreater(t[drop_first].phases["dns"].duration_ms, 990)
        # REA call 30: the lost A query (frame 34) and its retry with a new id (frame 37).
        dns = {int(p["frame.number"]): p for p in rea_packets("30-inspect_packet_capture-otel-dns.json")}
        self.assertNotEqual(dns[34]["dns.id"], dns[37]["dns.id"])

    def test_reused_connection_is_skipped_not_zero(self):
        t = analyse_batches(self.tmp.name, [self.events])
        second = t[self.ids[5]]
        for ph in ("dns", "tcp", "tls"):
            self.assertEqual(second.phases[ph].status, "not performed", ph)

    def test_server_span_is_a_separate_observer(self):
        srv = [e for e in self.events if e["observer"].startswith("otel-server:")]
        self.assertEqual(len(srv), 12)
        self.assertTrue(all("excludes the network round trip" in e["correlation"] for e in srv))

    def test_client_span_without_subspans_is_not_split(self):
        doc = {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "c"}}]},
               "scopeSpans": [{"scope": {"name": "x"}, "spans": [{
                   "traceId": "W7mdZf0p5rJ6x7c8n7Cx9A==", "spanId": "AQIDBAUGBwg=", "name": "GET", "kind": "SPAN_KIND_CLIENT",
                   "startTimeUnixNano": "1797275756000000000", "endTimeUnixNano": "1797275757000000000",
                   "attributes": [{"key": "http.request.method", "value": {"stringValue": "GET"}}]}]}]}]}
        p = os.path.join(self.tmp.name, "one.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        events, meta = otel.convert(p, "lab", "otel")
        self.assertEqual(events, [])
        self.assertEqual(meta["unsplit"], ["5bb99d65fd29e6b27ac7b73c9fb0b1f4"])  # base64 id -> hex
        self.assertEqual(ingest.detect(p), "otel")

    def test_detected_by_add(self):
        self.assertEqual(ingest.detect(TRACES), "otel")


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class OtelAgainstWire(unittest.TestCase):
    def test_exact_join_and_agreement_with_pcap(self):
        ev_o, _ = otel.convert(TRACES, "lab", "otel")
        ev_p, _ = pcap.convert(PCAP, "lab", "otel")
        with tempfile.TemporaryDirectory() as tmp:
            t = analyse_batches(tmp, [ev_p, ev_o])
        ids = wire_trace_ids()
        self.assertEqual(set(t), set(ids))  # pcap named every request by its traceparent trace id
        for rid in ids:
            for ph in ("dns", "tcp", "app", "transfer"):
                main = t[rid].phases[ph]
                for o in main.others:
                    if o.status == "observed" and main.status == "observed" and o.observer == "otel:lab-client":
                        self.assertLessEqual(abs(o.duration_ms - main.duration_ms),
                                             max(5.0, 0.1 * main.duration_ms), (rid, ph))


if __name__ == "__main__":
    unittest.main()
