"""The ten known-answer scenarios of docs/archive/plans/phase-3.md 3A (+ one extra, see `dataloss-rto`)."""
from dataclasses import dataclass, field

DNS_ANSWERS = {"proto": "udp", "sport": 53}


def delay(name, d, ms, **match):
    return {"name": name, "dir": d, "match": match, "delay_ms": ms}


@dataclass
class Scenario:
    id: str
    desc: str
    rules: callable = lambda rep: []          # rep -> list of tun_netem rules
    https: bool = False
    keylog: bool = False                      # client writes SSLKEYLOGFILE and nir gets --tls-keylog
    path: str = "/delay/0"
    curl_n: int = 5
    chrome_n: int = 3
    chrome_skip: str = ""                     # reason when Chrome is not run
    expect_blame: str = None                  # phase nir's finding must name (None = "no phase exceeded")
    inject: dict = field(default_factory=dict)  # phase -> injected ms (ground truth, plus the base overhead)
    thresholds: dict = field(default_factory=dict)  # nir --threshold overrides (only where the injection is below the default)
    server_nir: bool = False                  # also run nir on the server-side capture (loss is invisible at the client)
    note: str = ""

    def rule_set(self, rep):
        return {"seed": 100 + rep, "rules": self.rules(rep)}


SCENARIOS = [
    Scenario("base", "nothing injected", expect_blame=None),
    Scenario("dns300", "DNS answers +300 ms", rules=lambda r: [delay("dns300", "s2c", 300, **DNS_ANSWERS)],
             expect_blame="dns", inject={"dns": 300}),
    Scenario("rtt250", "every packet +125 ms each way (RTT 250), DNS exempt", https=True, keylog=True,
             rules=lambda r: [delay("rtt125", "both", 125, not_port=53)],
             expect_blame="tcp", inject={"tcp": 250, "tls": 250, "app": 250}),
    Scenario("tls400", "server TLS handshake records +400 ms", https=True, keylog=True,
             rules=lambda r: [delay("tls400", "s2c", 400, proto="tcp", first_byte=0x16)],
             expect_blame="tls", inject={"tls": 400}),
    Scenario("ttfb800", "server /delay/800", path="/delay/800", rules=lambda r: [],
             expect_blame="app", inject={"app": 800}, thresholds={"app": 500},
             note="800 ms is below nir's default app threshold (1000 ms), so the run uses --threshold app=500"),
    Scenario("synloss", "first SYN dropped", rules=lambda r: [
        {"name": "syn1", "dir": "c2s", "match": {"proto": "tcp", "flags": "syn"}, "drop_nth": [1]}],
             expect_blame="tcp", inject={"tcp": 1000}),
    Scenario("dataloss", "first server data segment of a 1 MB response dropped", path="/bytes/1000000",
             rules=lambda r: [{"name": "data1", "dir": "s2c", "match": {"proto": "tcp", "min_payload": 1}, "drop_nth": [1]}],
             chrome_n=0, chrome_skip="1 MB body; HAR timings add nothing to the loss question", server_nir=True,
             thresholds={"app": 150, "transfer": 150}),
    Scenario("dataloss-rto", "EXTRA: first server data segment of a 100-byte response dropped (nothing behind it, so an RTO, not fast retransmit)",
             path="/bytes/100",
             rules=lambda r: [{"name": "data1", "dir": "s2c", "match": {"proto": "tcp", "min_payload": 1}, "drop_nth": [1]}],
             chrome_n=0, chrome_skip="extra scenario, curl only", server_nir=True, thresholds={"app": 50, "transfer": 50}),
    Scenario("loss5", "5% random loss both ways, 2 MB download, seed fixed", path="/bytes/2000000",
             rules=lambda r: [{"name": "loss5", "dir": "both", "loss_pct": 5}],
             chrome_n=0, chrome_skip="2 MB body; HAR timings add nothing to the loss question", server_nir=True),
    Scenario("combo", "DNS +150 ms and server /delay/600", path="/delay/600",
             rules=lambda r: [delay("dns150", "s2c", 150, **DNS_ANSWERS)],
             expect_blame="dns", inject={"dns": 150, "app": 600}, thresholds={"app": 500},
             note="NIR names the EARLIEST slow phase (dns) as where the delay starts; app is the largest. "
                  "600 ms is below the default app threshold, so --threshold app=500"),
    Scenario("https-nokeys", "tls400 without the key log", https=True, keylog=False,
             rules=lambda r: [delay("tls400", "s2c", 400, proto="tcp", first_byte=0x16)],
             chrome_n=0, chrome_skip="same traffic as tls400", expect_blame="tls", inject={"tls": 400}),
]
