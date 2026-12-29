"""Requests that did not work (schema 1.10): each kind of trouble is named, with what the capture proves.

Every capture is built here packet by packet, so the right answer is known. The second half checks the other side:
what must NOT be called a failure."""
import json
import os
import struct
import tempfile
import unittest

from helpers import HAVE_TSHARK
import pcapgen as g
from pcapgen import ACK, CLIENT, PSH, REQ, RESOLVER, SERVER, SYN
from nir import failures, gui, importer, ingest, report, schema, store
from nir.timeline import analyse

RST, FIN = 4, 1
ROUTER = "10.0.0.254"


def ask(t, rcode=None, name=b"\x01h\x04test\x00", number=7, port=5000, after=0.02):
    """One DNS question, answered with `rcode` after `after` seconds, or not at all."""
    out = [(t, g.udp(CLIENT, RESOLVER, port, 53, g.dns_message(number, False, 0, name=name)))]
    if rcode is not None:
        out.append((t + after, g.udp(RESOLVER, CLIENT, 53, port, g.dns_message(number, True, rcode, name=name))))
    return out


def c(port, seq, ack, flags, data=b""):
    return g.tcp(CLIENT, SERVER, 40000, port, seq, ack, flags, data)


def s(port, seq, ack, flags, data=b""):
    return g.tcp(SERVER, CLIENT, port, 40000, seq, ack, flags, data)


def opened(port, t=10.0):
    return [(t, c(port, 100, 0, SYN)), (t + 0.03, s(port, 500, 101, SYN | ACK)), (t + 0.031, c(port, 101, 501, ACK))]


def icmp(who, code, about):
    """ICMP "destination unreachable" about the packet `about`, sent by `who`."""
    b = struct.pack("!BBHI", 3, code, 0, 0) + about[14:14 + 28]
    b = b[:2] + struct.pack("!H", g._csum(b)) + b[4:]
    return g._ip(who, CLIENT, 1, b)[0]


def client_hello(name=b"h.test"):
    sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = b"\x03\x03" + b"r" * 32 + b"\0" + b"\0\2\x13\1" + b"\1\0" + struct.pack("!H", len(sni)) + sni
    hello = b"\1" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\3\1" + struct.pack("!H", len(hello)) + hello


def record(kind, body):
    return bytes([kind]) + b"\3\3" + struct.pack("!H", len(body)) + body


HELLO = client_hello()
SERVER_HELLO = record(22, b"\x02\0\0\x2e\3\3" + b"s" * 32 + b"\0\x13\1\0" + b"\0\6\0\x2b\0\2\3\4")
SECURING = opened(443) + [(10.04, c(443, 101, 501, ACK | PSH, HELLO))]
SENT = opened(80) + [(10.04, c(80, 101, 501, ACK | PSH, REQ))]
AFTER = 101 + len(REQ)
CONNECT = b"CONNECT h.test:443 HTTP/1.1\r\nHost: h.test:443\r\n\r\n"


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class Built(unittest.TestCase):
    def read(self, frames):
        """(answer, analysis, the line about the file) of a capture with these frames."""
        with tempfile.TemporaryDirectory() as tmp:
            path, db = os.path.join(tmp, "t.pcap"), os.path.join(tmp, "x.db")
            g.write_pcap(path, sorted(frames, key=lambda f: f[0]))
            conn = store.connect(db)
            try:
                item = ingest.add_files(conn, db, [("t.pcap", path)], "b", "s")[0]
                self.assertEqual((item.error, item.rejects), ("", 0))
                a = analyse(conn, "b", "s")
            finally:
                conn.close()
        return gui.simple_answer(a), a, item.line()

    def says(self, frames, headline, *lines):
        answer, a, _ = self.read(frames)
        self.assertEqual(answer["headline"], headline)
        for line in lines:
            self.assertIn(line, "\n".join(answer["lines"]))
        self.assertIn(headline, report.render_text(a))
        self.assertIn(headline, report.render_markdown(a))
        self.assertEqual(json.loads(report.render_json(a))["answer"]["headline"], headline)
        return answer, a


class Lookups(Built):
    def test_name_that_does_not_exist(self):
        self.says(ask(10, 3), "The DNS server found no address for h.test: NXDOMAIN.", "lookup failed: NXDOMAIN after 20 ms")

    def test_dns_server_with_a_problem(self):
        self.says(ask(10, 2, after=3.0), "The DNS server found no address for h.test: SERVFAIL.",
                  "lookup failed: SERVFAIL after 3,000 ms", "not at the website")

    def test_dns_server_that_never_answers(self):
        self.says(ask(10) + ask(11) + ask(13), "The DNS server never answered the question for h.test.",
                  "asked 3 times over 3,000 ms")
        self.says(ask(10) + ask(15, number=9, port=5001), "The DNS server never answered the question for h.test.",
                  "asked 2 times over 5,000 ms")

    def test_dns_server_that_is_not_there(self):
        question = ask(10)
        self.says(question + [(10.05, icmp(RESOLVER, 3, question[0][1]))],
                  "The DNS server could not be reached, so there is no address for h.test.",
                  f"{RESOLVER} answered that no service is listening on that port")

    def test_the_same_failure_again_and_again(self):
        frames = [f for i in range(4) for f in ask(10 + 60 * i, 3, number=i, port=5000 + i)]
        self.says(frames, "The DNS server found no address for h.test: NXDOMAIN.", "It happened 4 times")
        a = self.read(frames)[1]
        g, = failures.groups(a)
        self.assertEqual(failures.sentence(g), "h.test: No address found (NXDOMAIN), 4 times, from 00:00:10 to 00:03:10 UTC.")
        g, = failures.groups(self.read([f for i in range(3) for f in ask(10 + 60 * i, number=i, port=5000 + i) + ask(11 + 60 * i, number=i, port=5000 + i)])[1])
        self.assertIn("The DNS server never answered, 3 times", failures.sentence(g))

    def test_how_often_is_counted_for_the_name_in_the_headline(self):
        bare = [f for i in range(5) for f in ask(10 + 60 * i, 3, name=b"\x04wpad\x00", number=i, port=5000 + i)]
        full = [f for i in range(3) for f in ask(20 + 60 * i, 3, number=20 + i, port=6000 + i)]
        self.says(bare + full, "The DNS server found no address for h.test: NXDOMAIN.", "It happened 3 times")

    def test_one_question_without_an_answer_proves_nothing(self):
        answer, a, _ = self.read(ask(10))
        self.assertEqual(a.requests, [])
        self.assertIn("no connection after them", answer["headline"])

    def test_a_name_that_worked_a_moment_later_did_not_fail(self):
        for frames in (ask(10, 2) + ask(12, 0, number=9, port=5001),
                       ask(10, 3, name=b"\1h\4test\3lan\0") + ask(10.03, 0)):   # the company's domain is tried first
            answer, a, _ = self.read(frames)
            self.assertEqual(a.requests, [])
            self.assertIn("no connection after them", answer["headline"])

    def test_how_long_a_moment_is(self):
        """The time limits that decide what belongs together, each a little below and a little above."""
        lan = b"\1h\4test\3lan\0"
        for frames, failed in (
                (ask(10, 2) + ask(19, 0, number=9, port=5001), 0), (ask(10, 2) + ask(22, 0, number=9, port=5001), 1),   # worked later
                (ask(10) + ask(24, number=9, port=5001), 1), (ask(10) + ask(26, number=9, port=5001), 0),   # one try of two, or two single ones
                (ask(10, 3) + ask(10.05, 3, number=9, port=5001), 1), (ask(10, 3) + ask(10.3, 3, number=9, port=5001), 2),   # one failure or two
                (ask(10, 3, name=lan) + ask(14, 0), 0), (ask(10, 3, name=lan) + ask(16, 0), 1)):   # the company's domain
            with self.subTest([t for t, _ in frames]):
                self.assertEqual(len(self.read(frames)[1].requests), failed)

    def test_dns_over_tcp_is_a_lookup_and_not_an_unused_connection(self):
        def framed(answer):
            m = g.dns_message(7, answer, 0)
            return struct.pack("!H", len(m)) + m
        _, a, _ = self.read(opened(53) + [(10.05, c(53, 101, 501, ACK | PSH, framed(False))),
                                          (10.1, s(53, 501, 101 + len(framed(False)), ACK | PSH, framed(True)))])
        self.assertEqual(a.requests, [])
        self.assertEqual(len(a.unjoined), 2)

    def test_a_harmless_failed_name_does_not_hide_the_slow_request(self):
        slow = SENT + [(12.04, s(80, 501, AFTER, ACK | PSH, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))]
        self.says(ask(9, 3, name=b"\4wpad\0") + slow, "Most of the delay was application response to h.test: 2,000 ms.",
                  "Names that DNS could not find: 1. For example wpad (NXDOMAIN)")


class NoWay(Built):
    def test_a_router_says_there_is_no_way(self):
        syn = c(443, 100, 0, SYN)
        self.says([(10, syn), (10.01, icmp(ROUTER, 1, syn))], f"{SERVER} could not be reached.",
                  f"{ROUTER} answered that this address cannot be reached")

    def test_a_firewall_says_it_is_not_allowed(self):
        syn = c(443, 100, 0, SYN)
        self.says([(10, syn), (10.01, icmp(ROUTER, 13, syn)), (11, syn)], f"{SERVER} could not be reached.",
                  "a rule blocks this connection")

    def test_a_server_that_fails_only_some_of_the_time(self):
        def attempt(t, port, refused):
            syn, back = g.tcp(CLIENT, SERVER, port, 8080, 100, 0, SYN), RST | ACK if refused else SYN | ACK
            return [(t, syn), (t + 0.01, g.tcp(SERVER, CLIENT, 8080, port, 0 if refused else 500, 101, back))]
        _, a, _ = self.read(attempt(10, 40001, True) + attempt(20, 40002, False) + attempt(30, 40003, True))
        group, = failures.groups(a)
        self.assertEqual((group.count, group.opened), (2, 1))
        self.assertIn("Refused 2 times, from 00:00:10 to 00:00:30 UTC. Connections to this server that did open in between: 1.",
                      failures.sentence(group))

    def test_an_icmp_answer_about_another_connection_changes_nothing(self):
        other = g.tcp(CLIENT, SERVER, 41111, 443, 100, 0, SYN, b"")
        _, a, _ = self.read(SENT + [(10.05, icmp(ROUTER, 1, other)), (10.1, s(80, 501, AFTER, ACK | PSH, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))])
        self.assertEqual([t.phases["tcp"].failure for t in a.requests], [""])


class CutOff(Built):
    def test_server_cuts_the_request(self):
        self.says(SENT + [(12, s(80, 501, AFTER, RST | ACK))], "h.test cut the connection after 1,960 ms without answering.",
                  "the server ended the connection after 1,960 ms")

    def test_the_client_gives_up(self):
        self.says(SENT + [(40.04, c(80, AFTER, 501, FIN | ACK))],
                  "h.test had not answered after 30,000 ms, and the client stopped waiting.")

    def test_the_recording_stops_first(self):
        _, a = self.says(SENT + ask(17, 0), "h.test had not answered yet when the recording ended: at least 6,980 ms.")
        self.assertEqual(round(a.requests[0].phases["app"].pending_ms), 6980)
        self.assertIsNone(a.requests[0].phases["app"].duration_ms)   # a lower bound is not a measurement

    def test_cut_while_securing(self):
        self.says(SECURING + [(10.1, s(443, 501, 101 + len(HELLO), RST | ACK))], "The connection to h.test ended while it was being secured.",
                  "A firewall that blocks this site can look exactly like this")

    def test_stopped_with_a_message(self):
        for number, word, meaning in ((40, "handshake_failure", "no encryption settings"), (45, "certificate_expired", "certificate")):
            self.says(SECURING + [(10.1, s(443, 501, 101 + len(HELLO), ACK | PSH, record(21, bytes([2, number]))))],
                      "The encrypted connection to h.test was stopped before any request.", word, meaning)

    def test_who_stopped_it_is_not_mixed_up(self):
        a1 = 101 + len(HELLO)
        self.says(SECURING + [(10.1, c(443, a1, 501, ACK | PSH, record(21, bytes([2, 80]))))],
                  "The encrypted connection to h.test was stopped before any request.",
                  "the client (the side that asked) stopped the handshake after 60 ms with the message internal_error",
                  "the encrypted connection was stopped before it was ready")
        self.says(SENT + [(40.04, c(80, AFTER, 501, FIN | ACK))], "h.test had not answered after 30,000 ms, and the client stopped waiting.",
                  "the program stopped waiting", "did the request arrive")

    def test_a_server_that_answered_the_hello_is_not_called_silent(self):
        old = SERVER_HELLO[:-8] + b"\0\6\0\x17\0\2\0\0"   # TLS 1.2, and the rest of the handshake was not recorded
        _, a, _ = self.read(SECURING + [(10.1, s(443, 501, 101 + len(HELLO), ACK | PSH, old))] + ask(17, 0))
        ph = a.requests[0].phases["tls"]
        self.assertEqual((ph.status, ph.failure, ph.pending_ms), ("unknown", "", None))

    def test_an_error_page_is_not_a_slow_step(self):
        answer, a = self.says(SENT + [(10.1, s(80, 501, AFTER, ACK | PSH, b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\n\r\nno"))],
                              "The server answered with the error 503: it had a problem of its own.",
                              "No step was slower than its limit. The longest step was Application response to h.test: 60 ms.", "Requests: 1, for example r1.")
        self.assertEqual(answer["error"], "503")
        self.assertEqual(a.requests[0].phases["transfer"].end.http_status, "503")
        self.assertFalse(answer["slow"])


    def test_which_answers_are_errors(self):
        def page(status):
            return SENT + [(10.1, s(80, 501, AFTER, ACK | PSH, b"HTTP/1.1 %d X\r\nContent-Length: 2\r\n\r\nno" % status))]
        for status, words in ((200, ""), (399, ""), (400, "did not accept"), (404, "did not accept"), (500, "a problem of its own"),
                              (599, "a problem of its own")):
            with self.subTest(status):
                answer, a, _ = self.read(page(status))
                text = " ".join([answer["headline"], *answer["lines"]])
                self.assertIn(words, text)
                self.assertEqual("with the error" in text, bool(words))
                self.assertEqual(answer.get("error"), str(status) if status >= 500 else None)


class NotHttp(Built):
    def test_a_database_is_listed_and_its_silence_is_only_a_clue(self):
        frames = opened(3306) + [(10.05, s(3306, 501, 101, ACK | PSH, b"J\0\0\0\n8.0.0\0" + b"x" * 60)),
                                 (10.06, c(3306, 101, 572, ACK | PSH, b"login" + b"y" * 20)),
                                 (13.06, s(3306, 572, 126, ACK | PSH, b"ok" * 10))]
        answer, a = self.says(frames, f"{SERVER} was silent for 3,000 ms at one point, but this is not HTTP, so it may not be a delay.",
                              "A clue, not a measurement")
        self.assertFalse(answer["slow"])
        self.assertEqual(a.requests[0].phases["app"].status, "unknown")

    def test_a_connection_that_stayed_unused(self):
        for frames, line in ((opened(80), "nothing was sent on it."),
                             (opened(443) + [(10.5, s(443, 501, 101, RST | ACK))], "The server ended it after 470 ms.")):
            _, a = self.says(frames, f"No step was slower than its limit. The longest step was TCP connect to {SERVER}: 30 ms.", line)
            self.assertTrue(a.requests[0].idle)

    def test_an_opened_connection_with_a_missing_packet_stays_and_claims_nothing(self):
        frames = opened(80)
        frames = [frames[0], *frames[2:], (10.5, c(80, 101, 501, FIN | ACK))]   # the SYN-ACK was not captured
        answer, a, _ = self.read(frames)
        self.assertEqual(len(a.requests), 1)
        self.assertEqual(a.requests[0].phases["tcp"].status, "unknown")
        self.assertFalse(a.requests[0].idle)
        self.assertNotIn("nothing was sent", " ".join([answer["headline"], *answer["lines"]]))

    def test_a_recording_that_started_too_late_says_so(self):
        _, a, line = self.read([(10, c(443, 5, 6, ACK | PSH, b"x" * 50)), (11, s(443, 6, 55, ACK | PSH, b"z" * 50))])
        self.assertEqual(a.requests, [])
        self.assertIn("already open when the recording began", line)


class Proxy(Built):
    """A company proxy: the browser asks it to open the way (CONNECT), then starts TLS inside."""
    START = opened(3128) + [(10.04, c(3128, 101, 501, ACK | PSH, CONNECT))]

    def test_the_handshake_inside_belongs_to_the_connection_to_the_server(self):
        ok = b"HTTP/1.1 200 Connection established\r\n\r\n"
        a1, b1 = 101 + len(CONNECT), 501 + len(ok)
        a2, b2 = a1 + len(HELLO), b1 + len(SERVER_HELLO)
        sent = record(23, b"q" * 60) + record(23, b"q" * 200)
        _, a, _ = self.read(self.START + [
            (10.54, s(3128, 501, a1, ACK | PSH, ok)), (10.55, c(3128, a1, b1, ACK | PSH, HELLO)),
            (10.65, s(3128, b1, a2, ACK | PSH, SERVER_HELLO)), (10.66, c(3128, a2, b2, ACK | PSH, sent)),
            (13.66, s(3128, b2, a2 + len(sent), ACK | PSH, record(23, b"q" * 500)))])
        way, inside = a.requests
        self.assertTrue(way.proxied and not inside.proxied)
        self.assertEqual((way.phases["app"].duration_ms, way.phases["tls"].status), (500.0, "not performed"))
        self.assertIsNone(way.phases["app"].split)   # the wait is not the server's own work
        self.assertEqual((inside.phases["tls"].duration_ms, inside.phases["app"].status), (110.0, "unknown"))
        self.assertEqual([inside.phases[p].status for p in ("dns", "tcp")], ["not performed"] * 2)

    def test_a_slow_refusal_is_the_proxys(self):
        self.says(self.START + [(12.04, s(3128, 501, 101 + len(CONNECT), ACK | PSH, b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))],
                  "Most of the delay was application response to h.test: 2,000 ms.", "it finds h.test and connects to it",
                  "The proxy answered with the error 502")


class Fields(unittest.TestCase):
    """What an event file may and may not say about trouble."""
    BASE = {"ts": "2026-12-28T10:00:00Z", "branch": "b", "service": "s", "request_id": "r"}

    def check(self, **fields):
        return schema.normalise_event({**self.BASE, **fields})

    def test_waiting_is_a_number_on_the_start_of_tls_or_app(self):
        self.check(phase="app", edge="start", pending_ms=5)
        for bad in ({"phase": "app", "edge": "end", "pending_ms": 5}, {"phase": "dns", "edge": "start", "pending_ms": 5},
                    {"phase": "app", "edge": "start", "pending_ms": -1}, {"phase": "app", "edge": "start", "pending_ms": "5"},
                    {"phase": "app", "edge": "start", "pending_ms": float("nan")}, {"phase": "app", "edge": "start", "pending_ms": True}):
            with self.subTest(bad), self.assertRaises(schema.SchemaError):
                self.check(**bad)

    def test_opened_is_checked(self):
        self.check(phase="tcp", edge="end", opened={"traffic": "none"})
        for bad in ([], "none", {}, {"traffic": "maybe"}, {"traffic": "none", "ended_by": "server"}, {"traffic": "none", "ended_by": "me", "ended_ms": 1},
                    {"traffic": "other", "wait_ms": 5}, {"traffic": "other", "wait_ms": "long"}):
            with self.subTest(bad), self.assertRaises(schema.SchemaError):
                self.check(phase="tcp", edge="end", opened=bad)

    def test_a_failure_in_other_words_is_shown_and_not_interpreted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "e.jsonl")
            with open(path, "w") as fh:
                fh.write(json.dumps({**self.BASE, "phase": "app", "edge": "start", "host": "h.test", "failure": "the <b>cat</b> sat on it"}) + "\n")
            conn = store.connect(os.path.join(tmp, "x.db"))
            self.assertEqual(importer.import_file(conn, path).rejects, 0)
            a = analyse(conn, "b", "s")
            conn.close()
            self.assertEqual(a.requests[0].phases["app"].failure, "the <b>cat</b> sat on it")
            from nir import web
            self.assertNotIn("<b>cat</b>", web._simple_html(a, "") + web._analysis_html(a, ""))


if __name__ == "__main__":
    unittest.main()
