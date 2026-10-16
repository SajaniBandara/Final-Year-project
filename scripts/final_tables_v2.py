#!/usr/bin/env python3
"""final_tables_v2.py -- long-form final tables, one row per (paper, experiment, point, method), carrying EVERY metric the specification lists
(supervisor 2026-10-16, A1-A6): M1 / DR / FPR (HF truth = per-action label), time to detection, M2 TVR, M3 UCR, M6 (post-warm-up mean +- 95 % CI of the per-cycle values,
never the last series row), M7, M10, M11, PDR from the detection-only run, and M4, M5, M11, containment and honest quarantines from the closed-loop twin.
Baselines (TAP, SFTO, eFADE) ride in the full detection-only run and are scored from its event log by their own alarm bit. UFCR / M11 are n/a for data-plane variants,
p = 100 shows DR only, and an ablation that removes something acting after detection (or only privacy / overhead) is judged on its own metric with no M1.
Reads docs/all_metrics_<paper>.csv (all_metrics.py). Output docs/final_tables/<paper>_<exp>.csv."""
import csv, glob, math, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
REPO = Path(__file__).resolve().parent.parent
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
OUT = REPO / "docs" / "final_tables"; OUT.mkdir(exist_ok=True)
DP = {"phantom": (2, 4), "vanguard": (6, 8), "nexus": (2, 4, 6, 8), "hydra": (2, 4, 6, 8)}      # data-plane variants: no FlowMod, UFCR n/a
BIT = {"TAP": 1 << 14, "SFTO": 1 << 15, "eFADE": 1 << 16}
OWN = {"ab4": "M7, M10", "ab7": "M4 (and containment by quarantine)", "ab8": "M11", "ab9": "M5, M4", "ab12": "M11", "ab11rot0": "M11 (key reuse)", "ab11rot1": "M11 (key reuse)",
       "nocrypto": "M7, M10", "nozerotrust": "honest quarantines, containment, M5, M11"}
NO_M1 = {"ab4", "ab7", "ab8", "ab9", "ab12", "ab11rot0", "ab11rot1", "nocrypto", "nozerotrust"}
def num(x):
    try: return float(x)
    except (TypeError, ValueError): return float("nan")
def load(paper):
    p = REPO / "docs" / f"all_metrics_{paper}.csv"
    return {r["tag"]: r for r in csv.DictReader(open(p))} if p.exists() else {}
_cache = {}
def scored(tag, n, mask=None):
    k = (tag, n, mask)
    if k in _cache: return _cache[k]
    f = glob.glob(str(RES / f"events_Attack*_{tag}.csv"))
    if not f: return None
    ev = es.parse(f[0]); _, s = es.score(ev, n, 64, 181, es.WARMUP_S, False, mask, "per_action"); t = es.time_to_detection(ev, n, 64, mask if mask is not None else None)
    _cache[k] = (s, t); return _cache[k]
def fmt(x, d=4):
    return "" if x is None or (isinstance(x, float) and x != x) else (f"{x:.{d}f}" if isinstance(x, float) else str(x))
def row_from(paper, exp, point, a, p, method, do, cl, n, arm_key, mask=None, baseline=False):
    r = dict(paper=paper, exp=exp, **point, variant=(f"S{a}" if a else "benign"), method=method)
    sc = scored(do["tag"], n, mask) if do else None
    if sc:
        s, t = sc
        r.update(M1=fmt(s["M1"]), DR=fmt(s["DR"]), FPR=fmt(s["FPR"]), TP_FN=s["TPFN"], TTD_median_cycles=fmt(t["median"], 1), TTD_mean_cycles=fmt(t["mean"], 2), undetected_attackers=t["undetected"])
    if do:
        for k in ("M2_TVR", "M3_UCR", "M6_ms", "PDR", "M7_bytes_per_pkt"):
            r[k] = fmt(num(do.get(k + "_mean"))); r[k + "_ci95"] = fmt(num(do.get(k + "_ci95")))
        r["M10_raw_ts_exposed"] = do.get("M10_raw_ts_exposed", ""); r["M10_next_hop_exposed"] = do.get("M10_next_hop_exposed", ""); r["same_run_as_full"] = int(baseline)
    if cl:
        r.update(cl_M4_lat_quarantine_ms=cl.get("M4_lat_quarantine_ms", ""), cl_M5_failover_max_ms=cl.get("M5_failover_max_ms", ""), cl_failover_events=cl.get("failover_events", ""),
                 cl_contained_pct=fmt(num(cl.get("contained_pct")), 1), cl_attackers=cl.get("attackers_all", ""), cl_honest_pct=fmt(num(cl.get("honest_pct")), 1), cl_M6_ms=fmt(num(cl.get("M6_ms_mean"))))
        r["cl_M11_UFCR_pct"] = "n/a (data plane)" if a in DP[paper] else cl.get("UFCR_pct", "")
    if p == 100:
        r["M1"] = "n/a (p=100: DR only)"; r["FPR"] = "n/a (p=100: DR only)"
    if paper == "vanguard" and method == "Lightweight":     # HF Lightweight has no hidden-forwarding detection by construction
        for k in ("M1", "DR", "FPR", "TTD_median_cycles", "TTD_mean_cycles"): r[k] = "n/a (no HF detection by construction)"
    if arm_key in NO_M1:
        r["M1"] = "n/a (judged on " + OWN[arm_key] + ")"; r["own_metric"] = OWN[arm_key]
    return r
def build(paper):
    A = load(paper); rows = []
    def get(tag): return A.get(tag)
    def methods(a, paper):
        m = [("full", None)]
        if paper in ("phantom", "nexus") and a in (1, 2): m.append(("TAP", BIT["TAP"]))
        if paper in ("phantom", "nexus") and a in (3, 4): m.append(("SFTO", BIT["SFTO"]))
        if paper in ("vanguard", "nexus") and a in (5, 6, 7, 8): m.append(("eFADE", BIT["eFADE"]))
        return m
    pfx = {"phantom": "ph", "vanguard": "vg", "nexus": "nx"}[paper]
    for tag, r in A.items():
        arm, mode, exp, cfg = r["arm"], r["mode"], r["exp"], r["cfg"]
        if mode != "do": continue
        a = int(r["attack"]) if r["attack"] not in ("", "0") else 0; p = int(r["pct"] or 0); n = int(r["N"] or 200)
        cltag = tag[:-3] + "_cl"; cl = get(cltag)
        pt = dict(point=cfg)
        if arm == "full":
            for name, mask in methods(a, paper):
                rows.append(row_from(paper, exp, dict(point=cfg, p=p), a, p, name, r, cl if name == "full" else None, n, "full", mask, baseline=mask is not None))
        elif arm == "light":
            rows.append(row_from(paper, exp, dict(point=cfg, p=p), a, p, "Lightweight", r, None, n, "light"))
        else:   # ablation / layer arm: own detection-only run and its closed-loop twin
            rows.append(row_from(paper, exp, dict(point=cfg, p=p), a, p, arm, r, cl, n, arm))
    by_exp = {}
    for r in rows: by_exp.setdefault(r["exp"], []).append(r)
    for exp, L in by_exp.items():
        keys = list(dict.fromkeys(k for r in L for k in r))
        with open(OUT / f"{paper}_{exp}.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=keys); w.writeheader(); w.writerows(L)
        print(paper, exp, len(L), "rows")
if __name__ == "__main__":
    for paper in (sys.argv[1:] or ["phantom", "vanguard", "nexus"]): build(paper)
