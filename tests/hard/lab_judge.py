"""Pass/fail rules for one lab run. Tolerances are fixed here, in advance of any result:
NIR vs ground truth: max(15 ms, 10 %); NIR vs TShark (same packets): 1 ms; NIR vs curl/HAR: max(15 ms, 10 %)."""
from .lab_nir import duration

TOL_MS, TOL_FRAC, SAME_PACKETS_MS = 15.0, 0.10, 1.0
LOSS_BLAME = {"dataloss": ("app", "transfer"), "dataloss-rto": ("app",), "loss5": None}  # None = any (or none)


def tol(ref):
    return max(TOL_MS, TOL_FRAC * ref)


def check(name, ok, detail):
    return {"name": name, "ok": bool(ok), "detail": detail}


def judge(scn, run):
    """-> list of checks. `run` has keys nir, tshark, tshark_extra, base, curl, nir_server, tshark_server_extra."""
    nir = run["nir"]
    if not nir["ok"]:
        return [check("nir_runs", False, nir["error"])]
    req = nir["chosen"]
    checks = [check("nir_runs", req is not None, f"{nir['n_requests']} request(s) in the timeline" if req else "no request reconstructed")]
    if req is None:
        return checks
    checks.append(blame_check(scn, req))
    checks += injected_checks(scn, req, run["base"])
    checks += same_packet_checks(req, run["tshark"])
    checks += SPECIFIC.get(scn.id, lambda *_: [])(scn, req, run)
    return checks


def blame_check(scn, req):
    got = req["delay_phase"]
    if scn.id in LOSS_BLAME:
        want = LOSS_BLAME[scn.id]
        if want is None:
            return check("blame", True, f"loss5 has no single expected phase; nir blames {got}")
        return check("blame", got in want, f"nir blames {got}; expected one of {want}")
    if scn.expect_blame is None:
        none = got is None and "No phase exceeded" in req["finding"]
        return check("blame", none, f"nir blames {got}; expected no phase ({req['finding'][:80]})")
    return check("blame", got == scn.expect_blame, f"nir blames {got}; expected {scn.expect_blame}")


def injected_checks(scn, req, base):
    out = []
    for phase, inj in scn.inject.items():
        truth = inj + base.get(phase, 0.0)
        got = duration(req, phase)
        ok = got is not None and abs(got - truth) <= tol(truth)
        out.append(check(f"truth_{phase}", ok, f"nir {fmt(got)} ms vs truth {truth:.1f} ms (injected {inj} + base {base.get(phase, 0.0):.1f}), tolerance {tol(truth):.1f} ms"))
    return out


def same_packet_checks(req, tsh):
    out = []
    for phase, t in tsh.items():
        p = req["phases"][phase]
        n = duration(req, phase)
        if t is None and n is None:
            continue
        if n is None and p["status"] == "ambiguous" and "capture incomplete" in (p["reason"] or ""):
            out.append(check(f"tshark_{phase}", True, f"nir ambiguous ({p['reason']}) where TShark gives {t:.3f} ms: conservative, accepted"))
            continue
        ok = n is not None and t is not None and abs(n - t) <= SAME_PACKETS_MS
        out.append(check(f"tshark_{phase}", ok, f"nir {fmt(n)} ms ({p['status']}) vs TShark {fmt(t)} ms, tolerance {SAME_PACKETS_MS} ms"))
    return out


def fmt(x):
    return "none" if x is None else f"{x:.3f}"


# ------------------------------------------------------------ scenario-specific checks
def synloss(scn, req, run):
    d = " | ".join(req["details"]["tcp"])
    return [check("syn_retransmission_named", "SYN retransmitted" in d, d[:200])]


def nokeys(scn, req, run):
    app, tr = req["phases"]["app"], req["phases"]["transfer"]
    hint = (app["hint"] or "") + (tr["hint"] or "")
    return [check("app_unknown_with_hint", app["status"] == "unknown" and "SSLKEYLOGFILE" in hint,
                  f"app {app['status']}; hint {'mentions SSLKEYLOGFILE' if 'SSLKEYLOGFILE' in hint else 'missing'}")]


def combo(scn, req, run):
    slow = {p for p, v in req["phases"].items() if v["slow"]}
    longest = max((p for p in req["phases"] if duration(req, p) is not None), key=lambda p: duration(req, p))
    return [check("slow_phases_listed", slow == {"dns", "app"}, f"slow phases {sorted(slow)}; expected ['app', 'dns']"),
            check("largest_phase", longest == "app", f"longest observed phase is {longest}")]


def data_loss(scn, req, run):
    tx = run["tshark_extra"]
    total = sum(v for k, v in run["tshark"].items() if k in ("app", "transfer") and v is not None)
    need = 200 if scn.id == "dataloss" else 90  # plan: one RTO (200 ms); extra scenario: Linux tail-loss probe fires after ~100 ms
    out = [check("rto_in_phase", total >= need, f"TShark app+transfer = {total:.1f} ms (expected >= {need} ms: one RTO / loss probe)")]
    out.append(retrans_check(run, "retransmission_noted_server_capture"))
    return out


def loss5(scn, req, run):
    out = [check("download_completed", run["client_rc"] == 0, f"curl exit {run['client_rc']}")]
    out.append(retrans_check(run, "retransmission_noted_server_capture"))
    return out


def retrans_check(run, name):
    """If TShark sees retransmissions in the server-side capture, nir must note one (or flag the gap) there."""
    n = run["tshark_server_extra"].get("retransmissions", 0)
    ns = run["nir_server"]
    if not ns or not ns["ok"] or ns["chosen"] is None:
        return check(name, False, f"nir failed on the server-side capture: {ns and ns['error']}")
    text = " ".join(" ".join(v) for v in ns["chosen"]["details"].values())
    noted = "retransmitted" in text or "GAP" in text
    return check(name, noted or n == 0, f"TShark counts {n} retransmitted segment(s) on the server-side capture; nir notes: {noted}")


SPECIFIC = {"synloss": synloss, "https-nokeys": nokeys, "combo": combo, "dataloss": data_loss,
            "dataloss-rto": data_loss, "loss5": loss5}
