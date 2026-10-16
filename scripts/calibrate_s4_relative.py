#!/usr/bin/env python3
"""calibrate_s4_relative.py -- theta_rel of the relative S4 rule by the SAME rule as U_thresh (supervisor 2026-10-16, C2): best MCC at FPR <= 1 % over benign + A3 + A4 on the default
(Los Angeles) trace, validation seeds 2 and 3, A3/A4 under the state label, cycles >= 45. The rule: fire iff util - ewma > theta, ewma_t = beta ewma + (1 - beta) util updated only while not
firing, beta = 0.95 (S1's analytic N_eff = 20), initialised at the first cycle. Writes docs/calibration/s4_relative.json. Also reports the absolute rule (U_thresh 0.37) on the same data."""
import glob, json, math, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
REPO = Path(__file__).resolve().parent.parent
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
NV, NR, W, T, BETA = 200, 64, 45, 180, 0.95
def load(tag):
    p = glob.glob(str(RES / f"events_Attack*_{tag}.csv")); return es.parse(p[0]) if p else None
def pos(ev, n):
    sc = [c for (c, nn), v in ev["state"].items() if nn == n and v > 0]; return set(range(min(sc), max(sc) + 1)) if sc else set()
def runs():
    L = []
    for s in (2, 3):
        for tag, att in ((f"cal_s10_A0_s{s}", 0), (f"cal_A3_s{s}", 3), (f"cal_A4_s{s}", 4)):
            ev = load(tag)
            if ev is None: raise SystemExit("missing " + tag)
            L.append((ev, att))
    return L
def evaluate(L, theta, absolute=None):
    tp = fp = fn = tn = 0
    for ev, att in L:
        for n in range(NV, NV + NR):
            p = pos(ev, n) if att else set(); ew = None
            for c in range(1, T + 1):
                u = ev["uv"].get((c, n))
                if u is None: continue
                u = u[0]
                if absolute is not None: a = u > absolute
                else:
                    if ew is None: ew = u; a = False
                    else:
                        a = (u - ew) > theta
                        if not a: ew = BETA * ew + (1 - BETA) * u
                if c < W: continue
                q = c in p
                if q and a: tp += 1
                elif q: fn += 1
                elif a: fp += 1
                else: tn += 1
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, MCC=es.mcc(tp, fp, fn, tn), FPR=(fp / (fp + tn) if fp + tn else float("nan")), DR=(tp / (tp + fn) if tp + fn else float("nan")))
if __name__ == "__main__":
    L = runs(); table = []
    for th in [round(0.01 * i, 3) for i in range(1, 100)]:
        r = evaluate(L, th); r["theta"] = th; table.append(r)
    feas = [t for t in table if t["FPR"] <= 0.01 and t["MCC"] == t["MCC"]]
    best = max(feas, key=lambda t: t["MCC"]) if feas else min(table, key=lambda t: t["FPR"])
    ab = evaluate(L, None, absolute=0.37)
    out = dict(rule="best MCC at FPR <= 1 % (benign + A3 + A4, state label), validation seeds 2,3, default trace", beta=BETA, theta_rel=best["theta"], at_best=best, absolute_0p37=ab, feasible=bool(feas),
               sweep=[{k: (round(v, 4) if isinstance(v, float) else v) for k, v in t.items()} for t in table[::5]])
    (REPO / "docs" / "calibration").mkdir(exist_ok=True); json.dump(out, open(REPO / "docs/calibration/s4_relative.json", "w"), indent=1)
    print("theta_rel", best["theta"], {k: (round(v, 4) if isinstance(v, float) else v) for k, v in best.items()}); print("absolute 0.37:", {k: (round(v, 4) if isinstance(v, float) else v) for k, v in ab.items()})
