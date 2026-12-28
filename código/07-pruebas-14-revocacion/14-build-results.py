#!/usr/bin/env python3
"""Block 14 - builds resultados/14-revocacion.csv (long format: one value per row, with unit) from
  14-propagation.csv      (E2 OCSP / E3 CRL propagation, output of 14-propagation.py)
  14-revcheck-summary.csv (E5 cost of one check, output of 14-revcheck-stats.py)
  14-stale-ocsp.csv       (E2b stale first answer of openssl ocsp, single clock)
  14-revocations.csv      (CA log: revocation instants of the hot-session identities)
and the hot-session events (E4/E1) read from the server logs of client-01, listed in SESSIONS.
Usage: python3 -I 14-build-results.py <raw dir> <propagation.csv> <output.csv>"""
import csv, datetime, os, sys

RAW, PROP, OUT = sys.argv[1:4]

def ms_of(day, hms):  # "2026-10-27", "08:40:34.658" -> epoch ms (UTC)
    d = datetime.datetime.strptime(f"{day} {hms}", "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=datetime.timezone.utc)
    return round(d.timestamp() * 1000)

rev = {r["serial"]: r for r in csv.DictReader(open(os.path.join(RAW, "14-revocations.csv"))) if r["event"] == "revoked"}
rows = []
def add(exp, model, method, series, metric, value, unit, notes=""):
    rows.append([exp, model, method, series, metric, value, unit, notes])

# E2 / E2b / E3 - propagation polls on client-02 (250 ms OCSP, 1000 ms CRL with PHC_CRL_MAXAGE=30)
for r in csv.DictReader(open(PROP)):
    exp = "E3" if r["method"] == "crl" else ("E2b" if "nonudge" in r["series"] else "E2")
    n = "client-02 clock vs CA clock (NTP offsets +41.0 / -16.5 ms, uncertainty ~58 ms)"
    add(exp, r["model"], r["method"], r["series"], "delay_from_revocation_start", r["delay_ms"], "ms", n)
    add(exp, r["model"], r["method"], r["series"], "delay_from_revocation_call_end", r["delay_after_revocation_call_ms"], "ms", n)
    add(exp, r["model"], r["method"], r["series"], "last_good_poll_minus_revocation_start", r["last_good_poll_minus_revocation_ms"], "ms",
        "negative = last good poll before the revocation" + ("; inconclusive for the stale answer: within clock uncertainty,"
        " see the single-clock test stale2-001" if exp == "E2b" else ""))
    if r["notes"]:
        add(exp, r["model"], r["method"], r["series"], "crl_publication", "", "", r["notes"])

# E2b - single clock on the CA: query, revoke without reload nudge, wait 10 s, query x3
st = list(csv.DictReader(open(os.path.join(RAW, "14-stale-ocsp.csv"))))
t_rev = int(rev["916765CA905488097B5ACC16E7041F3D"]["epoch_ms"])
for r in st:
    add("E2b", "composite", "ocsp", "stale2-001 (CA only)", f"answer_{r['step']}", r["ocsp_status"], "status",
        f"{int(r['epoch_ms']) - t_rev} ms after revocation start")

# E4 / E1 - hot session (server client-01: 9400 no check, 9401 OCSP re-check every 30 s; client client-02)
# (model, run, serial, cut, messages accepted after revocation on 9401, on 9400, reconnect 9400, reconnect 9401 check ms, notes)
DAY = "2026-12-28"
SESSIONS = [
    ("classic", "rev2-classic-3", "6230ACCA56C2A50BAC90C5515FBF70A117153E0D", "16:53:33.763", [], ["16:53:36.845"],
     "accepted", "20.80", "no client message between revocation and cut on 9401"),
    ("chimera", "rev2-chimera-3", "3F2730885B986D0A1DB5C1B247D30159ACCFBC3A", "16:57:59.556", ["16:57:44.010", "16:57:57.765"],
     ["16:57:55.327"], "accepted", "17.20", ""),
    ("composite", "rev2-composite-3", "916765CA905488097B5ACC16E7041F3B", "17:18:13.614", [], ["17:19:09.015"],
     "accepted", "9.10", "no client message between revocation and cut on 9401; reconnections at 17:27"),
]
for model, run, serial, cut, acc9401, acc9400, rec9400, rec9401, notes in SESSIONS:
    t0 = int(rev[serial]["epoch_ms"])
    n = "server clock (client-01) vs CA clock (NTP offsets -16.5 / +19.1 ms, uncertainty ~36 ms)"
    add("E4", model, "ocsp", run, "session_cut_after_revocation", ms_of(DAY, cut) - t0, "ms", n + ("; " + notes if notes else ""))
    add("E4", model, "ocsp", run, "recheck_interval", 30, "s", "PHC_RECHECK_SECS")
    for t in acc9401:
        add("E4", model, "ocsp", run, "message_accepted_after_revocation", ms_of(DAY, t) - t0, "ms", "exposure window, port 9401")
    for t in acc9400:
        add("E1", model, "none", run, "message_accepted_after_revocation", ms_of(DAY, t) - t0, "ms", "port 9400, session never cut")
    add("E1", model, "none", run, "reconnection_with_revoked_cert", rec9400, "result", "port 9400")
    add("E4", model, "ocsp", run, "reconnection_with_revoked_cert", "rejected", "result", f"REVOKED after TLS handshake; check {rec9401} ms")

# E5 - cost of one check from client-01 (n = 200 after 20 warm-up)
for r in csv.DictReader(open(os.path.join(RAW, "14-revcheck-summary.csv"))):
    s = f"{r['host']} n={r['n']}"
    for m in ("median", "mean", "sd", "p95", "min", "max"):
        add("E5", r["model"], r["method"], s, f"check_{m}", r[f"{m}_ms"], "ms",
            "CRL from cache (signature verified each time)" if r["method"] == "crl" else "one OCSP request with nonce")
    add("E5", r["model"], r["method"], s, "first_check", r["first_check_ms"], "ms",
        "iteration 0: CRL download + verification" if r["method"] == "crl" else "iteration 0: first OCSP request of the process")

with open(OUT, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["experiment", "model", "method", "series", "metric", "value", "unit", "notes"])
    w.writerows(rows)
print(f"{len(rows)} rows -> {OUT}")
