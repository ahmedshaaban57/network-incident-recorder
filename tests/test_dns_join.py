"""Hard-test bug L2: a browser opens a spare connection first; DNS belongs to the request that waited for it."""
import unittest
from unittest import mock

from nir.adapters import pcap


def _tcp(n, t, stream, src, dst, syn=False, ack=True, length=0, **kw):
    row = {"frame.number": str(n), "frame.time_epoch": f"{t:.6f}", "tcp.stream": stream,
           "tcp.srcport": src, "tcp.dstport": dst, "tcp.flags.syn": str(syn).lower(),
           "tcp.flags.ack": str(ack).lower(), "tcp.len": str(length)}
    row.update(kw)
    return row


def _req(rid, uri):
    return {"http.request": "true", "http.request.method": "GET", "http.request.uri": uri,
            "http.host": "web.test", "http.request.line": [f"X-Request-ID: {rid}"]}


def _resp(req_frame):
    return {"http.response": "true", "http.request_in": str(req_frame), "http.response.code": "200"}


ROWS = [
    {"frame.number": "1", "frame.time_epoch": "1.000000", "udp.srcport": "5000", "udp.dstport": "53",
     "dns.id": "0x1", "dns.flags.response": "0", "dns.qry.name": "web.test", "dns.qry.type": "1"},
    {"frame.number": "2", "frame.time_epoch": "1.300000", "udp.srcport": "53", "udp.dstport": "5000",
     "dns.id": "0x1", "dns.flags.response": "1", "dns.qry.name": "web.test", "dns.qry.type": "1",
     "dns.response_to": "1", "dns.time": "0.3", "dns.flags.rcode": "0"},
    # spare connection A opens first, carries only the later favicon request
    _tcp(3, 1.301, "0", "41000", "80", syn=True, ack=False),
    # connection B opens 2 ms later and carries the page request
    _tcp(4, 1.303, "1", "41001", "80", syn=True, ack=False),
    _tcp(5, 1.551, "0", "80", "41000", syn=True),
    _tcp(6, 1.553, "1", "80", "41001", syn=True),
    _tcp(7, 1.554, "1", "41001", "80", length=50, **_req("page", "/")),
    _tcp(8, 1.810, "1", "80", "41001", length=100, **_resp(7)),
    _tcp(9, 1.900, "0", "41000", "80", length=50, **_req("icon", "/favicon.ico")),
    _tcp(10, 2.150, "0", "80", "41000", length=100, **_resp(9)),
]


class SpareConnection(unittest.TestCase):
    def test_dns_goes_to_the_request_that_waited_for_it(self):
        with mock.patch.object(pcap, "run_tshark", return_value=[dict(r) for r in ROWS]), \
                mock.patch.object(pcap, "tshark_version", return_value="tshark test"):
            events, _ = pcap.convert(__file__, "b", "s")
        dns = [e for e in events if e["phase"] == "dns" and e["edge"] in ("start", "end")]
        self.assertEqual({e["request_id"] for e in dns}, {"page"})
        self.assertTrue(all("joined by name and order" in e["correlation"] for e in dns))

    def test_encrypted_spare_connection_does_not_take_the_lookup(self):
        # Lab rtt250/tls400 with Chrome, no key log: the spare (opened first) only does the TLS
        # handshake; the used connection sends encrypted records after it.
        def tls(n, t, stream, src, dst, hs=None, ct=(), **kw):
            r = _tcp(n, t, stream, src, dst, length=100, **kw)
            if hs:
                r["tls.handshake.type"] = [hs]
            if ct:
                r["tls.record.content_type"] = list(ct)
            return r
        sni = {"tls.handshake.extensions_server_name": ["web.test"]}
        v13 = {"tls.handshake.extensions.supported_version": ["0x0304"]}
        rows = ROWS[:2] + [
            _tcp(3, 1.301, "0", "41000", "443", syn=True, ack=False),
            _tcp(4, 1.551, "0", "443", "41000", syn=True),
            tls(5, 1.552, "0", "41000", "443", hs="1", ct=("22",), **sni),
            _tcp(6, 1.560, "1", "41001", "443", syn=True, ack=False),
            tls(7, 1.800, "0", "443", "41000", hs="2", ct=("22", "20", "23"), **v13),
            tls(8, 1.801, "0", "41000", "443", ct=("20", "23")),
            _tcp(9, 1.810, "1", "443", "41001", syn=True),
            tls(10, 1.811, "1", "41001", "443", hs="1", ct=("22",), **sni),
            tls(11, 2.060, "1", "443", "41001", hs="2", ct=("22", "20", "23"), **v13),
            tls(12, 2.061, "1", "41001", "443", ct=("20", "23")),
            tls(13, 2.062, "1", "41001", "443", ct=("23",)),
            tls(14, 2.300, "1", "443", "41001", ct=("23",)),
        ]
        with mock.patch.object(pcap, "run_tshark", return_value=[dict(r) for r in rows]), \
                mock.patch.object(pcap, "tshark_version", return_value="tshark test"):
            events, _ = pcap.convert(__file__, "b", "s")
        dns = [e for e in events if e["phase"] == "dns" and e["edge"] in ("start", "end")]
        self.assertTrue(dns)
        self.assertEqual({e["request_id"] for e in dns}, {"test_dns_join.py:tcp1#1"})


if __name__ == "__main__":
    unittest.main()
