#!/usr/bin/env python3
"""nexus_report.py -- NEXUS pooled tables (each variant is a separate run; macro MCC over the eight plus per variant).
M1/DR/FPR come from the detection-only runs. A method out of scope for a variant (TAP outside A1/A2, SFTO outside A3/A4, eFADE outside A5-A8) is
scored with ZERO alarms on the same variant's full-arm event log (so TP+FN is identical) -- supervisor 2026-10-08, "out-of-scope baseline = zero detection".
Lightweight: its own runs. N3 'Full' is the N1 full arm at the same p.   usage: nexus_report.py -> docs/nexus/nexus_n1.csv, nexus_n2.csv, nexus_n3.csv"""
import csv, glob, json, math, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
REPO = Path(__file__).resolve().parent.parent
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
SCOPE = {"tap": (1, 2), "sfto": (3, 4), "efade": (5, 6, 7, 8)}
def score(tag, n_veh=200, zero=False, arm="full"):
    f = glob.glob(str(RES / f"events_Attack*_{tag}.csv"))
    if not f: return None
    ev = es.parse(f[0])
    mask = 0 if zero else {"tap": 1 << 14, "sfto": 1 << 15, "efade": 1 << 16}.get(arm)
    _, s = es.score(ev, n_veh, 64, 181, es.WARMUP_S, False, mask)
    return s
def method_m1(exp, cfg, a, method, n_veh=200):
    full = f"nx_{exp}_{cfg}_full_do"
    if method == "full": return score(full, n_veh)
    if method == "light": return score(f"nx_{exp}_{cfg}_light_do", n_veh)
    if method == "sfto":
        s = score(full, n_veh, arm="sfto") if a in SCOPE["sfto"] else score(full, n_veh, zero=True)
        return s
    if a in SCOPE[method]: return score(full, n_veh, arm=method)      # TAP / eFADE ride inside the full run (2026-10-12)
    return score(full, n_veh, zero=True)
def table(exp, cfgs, label, methods, n_of=lambda c: 200):
    rows = []
    for key, cfg_of in cfgs:
        for m in methods:
            per = {}
            for a in range(1, 9):
                s = method_m1(exp, cfg_of(a), a, m, n_of(key))
                per[a] = None if s is None else s
            ok = [v for v in per.values() if v is not None]
            r = dict(x=key, method=m)
            for a in range(1, 9): r[f"A{a}_M1"] = None if per[a] is None else round(per[a]["M1"], 4)
            m1 = [v["M1"] for v in ok if v["M1"] == v["M1"]]
            r["macro_M1"] = round(sum(m1) / len(m1), 4) if len(ok) == 8 and m1 else None
            r["macro_DR"] = round(sum(v["DR"] for v in ok if v["DR"] == v["DR"]) / max(1, len(ok)), 4) if len(ok) == 8 else None
            r["macro_FPR"] = round(sum(v["FPR"] for v in ok if v["FPR"] == v["FPR"]) / max(1, len(ok)), 4) if len(ok) == 8 else None
            rows.append(r)
    return rows
def write(name, rows):
    with open(REPO / "docs" / "nexus" / name, "w", newline="") as f:
        keys = []
        for r in rows:
            for k in r:
                if k not in keys: keys.append(k)
        w = csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(rows)
    print(name, len(rows), "rows")
def main():
    M = ["full", "light", "tap", "sfto", "efade"]
    write("nexus_n1.csv", table("n1", [(p, (lambda a, p=p: f"A{a}_p{p}")) for p in (20, 40, 60, 80, 100)], "n1", M))
    write("nexus_n2.csv", table("n2", [(n, (lambda a, n=n: f"N{n}_A{a}")) for n in (100, 160, 220, 280, 340, 400)], "n2", M, n_of=lambda n: n))
    rows = []
    for lay in ("nocrypto", "nolstm", "nozerotrust"):
        for p in (20, 40, 60, 80, 100):
            per = {}
            for a in range(1, 9):
                per[a] = score(f"nx_n3_{lay}_A{a}_p{p}_{lay}_do")
            ok = [v for v in per.values() if v]
            r = dict(x=p, method=lay)
            for a in range(1, 9): r[f"A{a}_M1"] = None if per[a] is None else round(per[a]["M1"], 4)
            m1 = [v["M1"] for v in ok if v["M1"] == v["M1"]]
            r["macro_M1"] = round(sum(m1) / len(m1), 4) if len(ok) == 8 and m1 else None
            rows.append(r)
    full = [r for r in table("n1", [(p, (lambda a, p=p: f"A{a}_p{p}")) for p in (20, 40, 60, 80, 100)], "n1", ["full"])]
    for r in full: r["method"] = "full"; rows.append(r)
    write("nexus_n3.csv", rows)
if __name__ == "__main__": main()
