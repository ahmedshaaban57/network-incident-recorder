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


if __name__ == "__main__":
    unittest.main()
