import contextlib
import io
import json
import os
import tempfile
import unittest

from nir import importer, store
from nir.cli import main
from nir.timeline import analyse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "fixtures", "incident-2026-12-10")
FILES = sorted(os.path.join(FIXTURE, f) for f in os.listdir(FIXTURE) if f.endswith(".jsonl"))
SCOPE = dict(branch="branch-north", service="payments-api",
             since="2026-12-10T08:55:00Z", until="2026-12-10T09:10:00Z")


def ev(ts, phase, edge, **kw):
    base = {"ts": ts, "branch": "b1", "service": "svc", "phase": phase, "edge": edge}
    base.update(kw)
    return base


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.conn = store.connect(os.path.join(self.tmp.name, "t.db"))

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def write(self, name, records):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w") as fh:
            for r in records:
                fh.write((r if isinstance(r, str) else json.dumps(r)) + "\n")
        return path

    def load(self, records, name="e.jsonl"):
        return importer.import_file(self.conn, self.write(name, records))


class FixtureTests(Base):
    def setUp(self):
        super().setUp()
        self.results = [importer.import_file(self.conn, f) for f in FILES]
        self.a = analyse(self.conn, **SCOPE)
        self.req = {t.request_id: t for t in self.a.requests}

    def test_three_requests_in_scope_and_other_branch_excluded(self):
        self.assertEqual(sorted(self.req), ["req-001", "req-002", "req-003"])

    def test_slow_dns_request(self):
        t = self.req["req-001"]
        self.assertEqual(t.phases["dns"].duration_ms, 2140.0)
        self.assertEqual(t.phases["tcp"].duration_ms, 32.0)
        self.assertEqual(t.phases["app"].duration_ms, 230.0)
        self.assertEqual(t.delay_phase, "dns")

    def test_slow_app_request(self):
        t = self.req["req-002"]
        self.assertEqual(t.phases["dns"].duration_ms, 18.0)
        self.assertEqual(t.phases["app"].duration_ms, 3200.0)
        self.assertEqual(t.delay_phase, "app")

    def test_missing_dns_start_is_unknown_not_estimated(self):
        dns = self.req["req-003"].phases["dns"]
        self.assertEqual(dns.status, "unknown")
        self.assertIsNone(dns.duration_ms)
        self.assertEqual(dns.display(), "unknown")
        self.assertIn("no dns start", dns.reason)
        self.assertIsNone(self.req["req-003"].delay_phase)
        self.assertIn("cannot be ruled out", self.req["req-003"].finding)

    def test_duplicate_ignored_and_does_not_inflate(self):
        self.assertEqual(sum(r.duplicates for r in self.results), 1)
        self.assertEqual(len(self.a.duplicates), 1)
        t = self.req["req-001"]
        self.assertEqual(len([e for e in t.events if e.phase == "dns"]), 2)
        self.assertEqual(t.phases["dns"].status, "observed")
        self.assertEqual(t.phases["dns"].duration_ms, 2140.0)

    def test_timeline_sorted_and_out_of_order_flagged(self):
        for t in self.a.requests:
            self.assertEqual([e.ts_us for e in t.events], sorted(e.ts_us for e in t.events))
        self.assertGreater(self.a.out_of_order, 0)

    def test_every_event_traces_to_source_line(self):
        for t in self.a.requests:
            for e in t.events:
                path, line = e.source.rsplit(":", 1)
                with open(os.path.join(ROOT, path) if not os.path.isabs(path) else path) as fh:
                    self.assertEqual(fh.read().splitlines()[int(line) - 1], e.raw)

    def test_tcp_joined_via_conn_id_binding(self):
        tcp = [e for e in self.req["req-002"].events if e.phase == "tcp"]
        self.assertTrue(all(e.join_key.startswith("conn_id c-102") for e in tcp))

    def test_identifierless_resolver_event_reported_not_joined(self):
        self.assertEqual(len(self.a.unjoined), 1)
        u = self.a.unjoined[0]
        self.assertIn("resolver.jsonl", u.evidence.source)
        self.assertEqual(u.candidates, ["req-002", "req-003"])
        for t in self.a.requests:
            self.assertNotIn(u.evidence.row_id, [e.row_id for e in t.events])

    def test_claims_kept_separate_from_observations(self):
        by_author = {c.author: c for c in self.a.claims}
        dns_claim = by_author["noc-chat"].assessment
        self.assertIn("req-001: consistent", dns_claim)
        self.assertIn("req-002: NOT supported", dns_claim)
        self.assertIn("req-003: cannot evaluate", dns_claim)
        self.assertIn("does not establish cause", dns_claim)

    def test_reimport_is_noop(self):
        again = importer.import_file(self.conn, FILES[0])
        self.assertTrue(again.skipped_already_imported)

    def test_window_filters_requests(self):
        a = analyse(self.conn, "branch-north", "payments-api",
                    since="2026-12-10T09:00:30Z", until="2026-12-10T09:01:10Z")
        self.assertEqual([t.request_id for t in a.requests], ["req-002"])


class OrderingTests(Base):
    def test_input_order_does_not_change_result(self):
        with open(os.path.join(FIXTURE, "proxy.jsonl")) as fh:
            lines = [l for l in fh.read().splitlines() if l and not l.startswith("#")]
        with open(os.path.join(FIXTURE, "client_trace.jsonl")) as fh:
            lines += [l for l in fh.read().splitlines() if l and not l.startswith("#")]
        results = []
        for i, order in enumerate((lines, list(reversed(lines)))):
            conn = store.connect(os.path.join(self.tmp.name, f"o{i}.db"))
            importer.import_file(conn, self.write(f"o{i}.jsonl", order))
            a = analyse(conn, "branch-north", "payments-api")
            results.append({t.request_id: {p: (ph.status, ph.duration_ms)
                                           for p, ph in t.phases.items()} for t in a.requests})
            conn.close()
        self.assertEqual(results[0], results[1])


class JoinAndQualityTests(Base):
    def test_shared_connection_is_ambiguous(self):
        self.load([
            ev("2026-01-01T00:00:00.000Z", "tcp", "start", conn_id="c1"),
            ev("2026-01-01T00:00:00.010Z", "tcp", "end", conn_id="c1"),
            ev("2026-01-01T00:00:00.020Z", "app", "start", conn_id="c1", request_id="r1"),
            ev("2026-01-01T00:00:00.030Z", "app", "end", conn_id="c1", request_id="r1"),
            ev("2026-01-01T00:00:00.040Z", "app", "start", conn_id="c1", request_id="r2"),
            ev("2026-01-01T00:00:00.050Z", "app", "end", conn_id="c1", request_id="r2"),
        ])
        a = analyse(self.conn, "b1", "svc")
        self.assertEqual(len(a.unjoined), 2)
        self.assertTrue(all(u.candidates == ["r1", "r2"] for u in a.unjoined))
        self.assertTrue(all("connection reuse" in u.reason for u in a.unjoined))
        for t in a.requests:
            self.assertEqual(t.phases["tcp"].status, "unknown")

    def test_conflicting_edges_are_ambiguous(self):
        self.load([
            ev("2026-01-01T00:00:00.000Z", "dns", "start", request_id="r1"),
            ev("2026-01-01T00:00:00.500Z", "dns", "start", request_id="r1"),
            ev("2026-01-01T00:00:01.000Z", "dns", "end", request_id="r1"),
        ])
        dns = analyse(self.conn, "b1", "svc").requests[0].phases["dns"]
        self.assertEqual(dns.status, "ambiguous")
        self.assertIsNone(dns.duration_ms)

    def test_content_duplicate_without_event_id(self):
        rec = ev("2026-01-01T00:00:00.000Z", "dns", "start", request_id="r1")
        res = self.load([rec, rec, ev("2026-01-01T00:00:00.040Z", "dns", "end", request_id="r1")])
        self.assertEqual(res.duplicates, 1)
        self.assertEqual(analyse(self.conn, "b1", "svc").requests[0].phases["dns"].duration_ms, 40.0)

    def test_same_timestamp_different_format_is_duplicate(self):
        res = self.load([ev("2026-01-01T00:00:00.000Z", "dns", "start", request_id="r1"),
                         ev("2026-01-01T02:00:00+02:00", "dns", "start", request_id="r1")])
        self.assertEqual(res.duplicates, 1)

    def test_event_id_reuse_with_different_payload_flagged(self):
        self.load([ev("2026-01-01T00:00:00.000Z", "dns", "start", request_id="r1", event_id="x"),
                   ev("2026-01-01T00:00:09.000Z", "dns", "start", request_id="r1", event_id="x")])
        a = analyse(self.conn, "b1", "svc")
        self.assertTrue(a.duplicates[0]["payload_differs"])

    def test_bad_lines_rejected_with_reason(self):
        res = self.load([
            ev("2026-01-01T00:00:00", "dns", "start"),          # no timezone
            ev("2026-01-01T00:00:00Z", "quic", "start"),        # unknown phase
            "not json",
            {"ts": "2026-01-01T00:00:00Z", "branch": "b1", "phase": "dns", "edge": "start"},
        ])
        self.assertEqual(res.rejects, 4)
        self.assertEqual(res.events, 0)
        self.assertIn("timezone", res.reject_messages[0])


class CliTests(Base):
    def test_demo_commands(self):
        db = os.path.join(self.tmp.name, "cli.db")
        out_md = os.path.join(self.tmp.name, "report.md")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--db", db, "import", *FILES]), 0)
            self.assertEqual(main(["--db", db, "report", "--branch", "branch-north",
                                   "--service", "payments-api", "--out", out_md]), 0)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(["--db", db, "timeline", "--branch", "branch-north", "--service",
                  "payments-api", "--format", "json"])
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["requests"][2]["phases"]["dns"]["status"], "unknown")
        with open(out_md) as fh:
            md = fh.read()
        self.assertIn("| req-003 | unknown |", md)
        self.assertIn("No root cause is established", md)


if __name__ == "__main__":
    unittest.main()


class SummaryTests(Base):
    def test_summary_counts_unknown_and_slow(self):
        from nir.timeline import summarize
        for f in FILES:
            importer.import_file(self.conn, f)
        s = summarize(analyse(self.conn, **SCOPE))
        self.assertEqual(s["requests"], 3)
        self.assertEqual(s["phases"]["dns"]["unknown"], 1)
        self.assertEqual(s["phases"]["dns"]["slow"], 1)
        self.assertEqual(s["phases"]["dns"]["max_request"], "req-001")
        self.assertEqual(s["delay_starts"], {"dns": 1, "app": 1, "none observed": 1})
