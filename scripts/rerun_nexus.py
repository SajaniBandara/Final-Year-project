#!/usr/bin/env python3
"""rerun_nexus.py -- NEXUS (all eight variants, one NS-3 run per variant, POOLED: macro MCC over the eight plus per variant), Manhattan, seed 1, 181 s
(supervisor 2026-10-08: joint 8-variant mode cancelled; out-of-scope baselines = zero detection).
N1 penetration p {20..100} (+ benign), N2 vehicle count N {100..400} at p = 40 (nested Manhattan trace), N3 system-level layer ablation:
Full / No-Crypto (--nocrypto_mode) / No-LSTM (--nolstm_mode) / No-ZeroTrust (single controller, controller keys, controller write access, compromised at p >= 33).
Methods: full (LRAD + head recalibrated on Manhattan benign validation runs), light (OBU only), TAP (A1,A2), SFTO (A3,A4, rides in the full DO run), adapted eFADE (A5-A8).
usage: rerun_nexus.py [--count] [--smoke] [--run] [--commit TAG] [--workers N]"""
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl
REPO = Path(__file__).resolve().parent.parent
TRACE = "mobility_manhattan_N400_perm.tcl"
THETA = str(REPO / "lstm_pipeline" / "cls_theta_manhattan.json"); P99 = str(REPO / "lstm_pipeline" / "feature_p99.json")
P5 = [20, 40, 60, 80, 100]; NS = [100, 160, 220, 280]; WIT = ["--witness_f=1", "--witness_window=10"]   # MOBIGUARD audit 2026-10-24: N ends at 280 (flow-table capacity)
# Manhattan re-calibration on benign + attack validation seeds 2,3 with the LA rules (docs/calibration_manhattan/): U_thresh by best MCC at FPR <= 1 %,
# S1 jitter suppression ON (OFF raises 4.3 % S1 false alarms per node-cycle there), SFTO theta matched to LRAD's benign rate (1.08 %), TAP margin
# unchanged (the same grid point matches LRAD at 0.93 %).
MANH_CAL = ["--s4_rel_theta=0.08", "--sfto_theta=0.303371", "--tap_margin=0.286763674", "--s4_blame_win_min=35"]   # MOBIGUARD audit 2026-10-24: recalibrated on the Falcon network (rerun_lib.MAP_VALUES applies them too)   # supervisor 2026-10-21: per-map calibration on Manhattan benign runs (seeds 2,3); S4 and both baselines at the same per-family benign rate as LA; S4 blame bar = Manhattan benign p99 of the top 10-cycle sum
# Supervisor audit 2026-10-17: No-LSTM = the LSTM switched off (the per-feature p99 substitute was a zero-tolerance crypto-counter rule fitted on
# the test seeds and beat Full). --nolstm_mode stays available.
LAYER = {"nocrypto": ["--nocrypto_mode=1"], "nolstm": ["--enable_lstm_inference=0", "--enable_lstm_cls=0"],
         "nozerotrust": ["--ab9_no_isolation=1", "--ab10_false_keys=1", "--ab12_legitimize=1", "--ab_compromise_model=1"]}
def J(exp, cfg, arm, mode, a, p, N=200, extra=()):
    tag = f"nx_{exp}_{cfg}_{arm}_{mode}"
    ex = list(extra) + MANH_CAL
    if arm == "full" and mode == "do" and a in (1, 2): ex.append("--enable_tap=1")        # TAP rides inside the full run (2026-10-12)
    if arm == "full" and mode == "do" and a in (5, 6, 7, 8): ex.append("--ride_baselines=1")   # eFADE rides inside the full run
    if arm not in ("efade", "tap"): ex += WIT + [f"--cls_theta_file={THETA}"]
    if arm == "full" and a in (3, 4) and mode == "do": ex.append("--enable_sfto=1")
    if arm == "light": ex.append("--lightweight_mode=1")
    if a in (5, 7) and arm not in ("efade", "tap"): ex.append("--ab_compromise_model=1")
    return dict(tag=tag, paper="NEXUS", exp=exp, cfg=cfg, arm=arm, mode=mode, attack=a, pct=p, N=N, trace=TRACE, extra=ex)
def jobs():
    L = []
    def scope(exp, cfgbase, a, p, N=200):
        out = [J(exp, cfgbase, "full", "do", a, p, N), J(exp, cfgbase, "full", "cl", a, p, N), J(exp, cfgbase, "light", "do", a, p, N)]
        return out
    L += [J("n1", "benign", "full", "do", 0, 0), J("n1", "benign", "full", "cl", 0, 0), J("n1", "benign", "light", "do", 0, 0)]
    for a in range(1, 9):
        for p in P5: L += scope("n1", f"A{a}_p{p}", a, p)
    for n in NS:
        L += [J("n2", f"N{n}_benign", "full", "do", 0, 0, n), J("n2", f"N{n}_benign", "light", "do", 0, 0, n)]
        for a in range(1, 9): L += scope("n2", f"N{n}_A{a}", a, 40, n)
    for lay, flags in LAYER.items():
        for m in ("do", "cl"): L.append(J("n3", f"{lay}_benign", lay, m, 0, 0, extra=flags))
        for a in range(1, 9):
            for p in P5:
                for m in ("do", "cl"): L.append(J("n3", f"{lay}_A{a}_p{p}", lay, m, a, p, extra=flags))
    return L
def main():
    ap = argparse.ArgumentParser(description=__doc__); ap.add_argument("--count", action="store_true"); ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--run", action="store_true"); ap.add_argument("--commit", default=None); ap.add_argument("--workers", type=int, default=12)
    a = ap.parse_args(); L = jobs(); assert len({j["tag"] for j in L}) == len(L)
    rl.save_manifest(L, REPO / "docs" / "nexus" / "nexus_manifest.json")
    if a.count:
        from collections import Counter
        print("NEXUS jobs:", len(L), dict(Counter(j["exp"] for j in L)), dict(Counter(j["arm"] for j in L))); return
    if a.smoke: rl.run_jobs([j for j in L if j["tag"] == "nx_n1_A7_p40_full_do"], a.commit, workers=1); return
    if a.run: rl.run_jobs(L, a.commit, workers=a.workers)
if __name__ == "__main__": main()
