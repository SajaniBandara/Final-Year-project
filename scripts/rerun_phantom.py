#!/usr/bin/env python3
"""rerun_phantom.py -- the PHANTOM paper (S1-S4, attacks A1-A4), seed 1, 181 s, frozen build (supervisor 2026-10-10).
Experiments: Exp1 penetration x intensity (delays 55, 100, 200 ms = 1.1/2/4 x Delta_max; A1/A3 also over K = 1..4 compromised controllers), Exp2 speed (10,40,70,100,130,150 km/h), Exp3 scale (N = 100,160,220,280,340
from the nested 400-vehicle trace), Exp4 AOEI (0.10,0.28,0.46,0.64,0.82,1.0), Exp5 default point (its own runs), ablations AB1,AB4,AB7,AB8,AB9,AB10,AB11,AB12,AB13
(AB2, AB3, AB5 are offline). Every LRAD configuration runs in detection-only (DO: M1/DR/FPR) and closed loop (CL: M2,M4,M5,M6,M11); TAP (A1,A2) is DO only; SFTO
rides in the A3/A4 LRAD runs (--enable_sfto, alarms separated by source).   usage: rerun_phantom.py [--count] [--smoke] [--run] [--assert COMMIT]"""
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl

# Supervisor 2026-10-17/18: delay levels = the spec's 1.1/2/4 x Delta_max only (25 ms dropped); N capped at 340 (beyond it benign hotspots approach TCAM capacity).
TRACE_MEAN_KMH = {10: 3.1, 40: 11.5, 70: 20.5, 100: 28.8, 130: 36.7, 150: 42.0}   # measured mean moving speed of mobility_urban_v<limit>.tcl
P5 = [20, 40, 60, 80, 100]; DELAYS = [273, 496, 992]; SPEEDS = [10, 40, 70, 100, 130, 150]; NS = [100, 160, 220, 280]
# MOBIGUARD audit 2026-10-24: delays = 1.1 / 2 / 4 x 248 ms (fixed attack sizes, supervisor); N ends at 280 (340 is beyond flow-table capacity: five S4
# modelling fixes tested, all broke flooding detection); Exp 2 on the highway traces (speed limit = label), dwell speed = the trace's measured mean.
HW_MEAN_KMH = {10: 7.9, 40: 37.3, 70: 63.5, 100: 82.0, 130: 99.4, 150: 108.0}   # docs/highway_speed_traces.csv
# Exp 2 vehicle delay with equalised attacked cycles (supervisor 2026-10-24): attacker share per speed so every speed has about the attacked
# roadside-unit-seconds of 10 km/h at 100 % (232; measured at p = 60 %: 139 / 600 / 826 / 932 / 1061 / 1079).
A2_EQ_P = {10: 100, 40: 23, 70: 17, 100: 15, 130: 13, 150: 13}
KS = [1, 2, 3, 4]   # Supervisor 2026-10-18: Exp 1 x-axis for the controller attacks A1/A3 = number of compromised controllers
RATIOS = [0.10, 0.28, 0.46, 0.64, 0.82, 1.0]; DEF_P, DEF_D = 40, 100
SPEED_P = 60   # supervisor 2026-10-11: Exp 2 default penetration 60 % (spec); Exp 3 and Exp 5 stay at the paper's 40 %
ENV = {}   # filled for AB13 (static threshold)

def J(exp, cfg, arm, mode, attack, pct, **kw):
    tag = f"ph_{exp}_{cfg}_{arm}_{mode}".replace(".", "p")
    extra = list(kw.pop("extra", []))
    # Supervisor 2026-10-12: the paper's compromise ladder (1,2,3,4 controllers at <33, 33, 66, 100) acts in EVERY arm of every variant, so the same attack
    # is applied whichever mechanism is ablated. The 33 % gate is gone; A1/A3 carry the ladder natively, the flag extends it to A2/A4.
    if attack != 0 and arm != "tap" and "--ab_compromise_model=1" not in extra: extra.append("--ab_compromise_model=1")
    # 2026-10-12: the baselines ride inside the full detection-only run (SFTO on A3/A4 as before, TAP now on A1/A2), scored from the same event log by
    # their own alarm bit, so TP+FN match by construction. There is no separate TAP run any more.
    if arm == "full" and attack in (1, 2) and mode == "do": extra.append("--enable_tap=1")
    if arm == "full" and attack in (3, 4) and mode == "do": extra.append("--enable_sfto=1")      # SFTO rides in the A3/A4 detection-only LRAD run
    return dict(tag=tag, paper="PHANTOM", exp=exp, cfg=cfg, arm=arm, mode=mode, attack=attack, pct=pct, extra=extra, **kw)

def trio(exp, cfg, attack, pct, **kw):
    """LRAD DO + CL, plus TAP DO for the timing variants."""
    out = [J(exp, cfg, "full", "do", attack, pct, **kw), J(exp, cfg, "full", "cl", attack, pct, **kw)]
    return out

def jobs():
    L = []
    # ---- Exp1 penetration x intensity
    L += trio("e1", "benign", 0, 0)
    for p in P5:
        for a in (1, 2):
            for d in DELAYS: L += trio("e1", f"A{a}_p{p}_d{d}", a, p, delay=d)
        for a in (3, 4): L += trio("e1", f"A{a}_p{p}", a, p)
    # Supervisor 2026-10-18: for the controller attacks (A1 delay, A3 flooding) p is quantised to whole controllers by the compromise ladder (p40 = p60),
    # so their Exp 1 curve is reported over K = 1..4 compromised controllers. The p runs above stay (the ablations' Full arm uses them).
    for K in KS:
        for d in DELAYS: L += trio("e1", f"A1_K{K}_d{d}", 1, DEF_P, delay=d, extra=[f"--n_compromised_controllers={K}"])
        L += trio("e1", f"A3_K{K}", 3, DEF_P, extra=[f"--n_compromised_controllers={K}"])
    # ---- Exp2 speed (limit label; trace + maxspeed set together)
    for s in SPEEDS:
        kw = dict(speed=s, trace=f"mobility_highway_v{s}.tcl")
        L += trio("e2", f"v{s}_benign", 0, 0, **kw)
        for a in (1, 3, 4): L += trio("e2", f"v{s}_A{a}", a, SPEED_P, **kw)
        # supervisor 2026-10-22: the vehicle delay attack is dwell-limited in Exp 2 (acts once per zone residence; residence uses the trace's measured
        # mean moving speed). The controller delay attack stays always-on: a compromised controller re-poisons after every handoff.
        L += trio("e2", f"v{s}_A2", 2, A2_EQ_P[s], **dict(kw, extra=["--hydra_dwell=1", "--hydra_compromise=0", f"--hydra_speed_kmh={HW_MEAN_KMH[s]}"]))
    # ---- Exp3 scale (nested subsets of one 400-vehicle trace)
    for n in NS:
        kw = dict(N=n, trace="mobility_urban_N400_perm.tcl")
        L += trio("e3", f"N{n}_benign", 0, 0, **kw)
        for a in (1, 2, 3, 4): L += trio("e3", f"N{n}_A{a}", a, DEF_P, **kw)
    # ---- Exp4 AOEI (selective target ratio; A3/A4 have no such knob: run once)
    for r in RATIOS:
        for a in (1, 2): L += trio("e4", f"r{r}_A{a}", a, DEF_P, extra=[f"--selective_target_ratio={r}"])
    for a in (3, 4): L += trio("e4", f"A{a}", a, DEF_P)
    # ---- Exp5 default point, own runs
    for a in (1, 2, 3, 4): L += trio("e5", f"A{a}", a, DEF_P)
    # ---- ablations. Full arm = the Exp1 delay-100 runs (same cfg id "A<a>_p<p>_d100" / "A<a>_p<p>").
    def cfg1(a, p): return f"A{a}_p{p}_d100" if a in (1, 2) else f"A{a}_p{p}"
    def abl(name, flags, attacks, pens, modes, exp=None):
        for a in attacks:
            for p in pens:
                for m in modes:
                    j = J("ab", cfg1(a, p), name, m, a, p, extra=flags); j["tag"] = f"ph_{name}_A{a}_p{p}_{m}"; j["exp"] = "ab"; j["grp"] = "e1"; L.append(j)
    abl("ab1", ["--enable_lrad_obu=0"], (1, 2, 3, 4), P5, ("do", "cl"))      # CL twins added 2026-10-11 (M4, M6 need them)
    abl("ab4", ["--ab4_direct_compare=1"], (2,), P5, ("do", "cl"))
    abl("ab7", ["--enable_quarantine=0"], (1, 2, 3, 4), P5, ("do", "cl"))
    abl("ab8", ["--ab8_single_rsu=1"], (1, 3), P5, ("do", "cl"))
    abl("ab9", ["--ab9_no_isolation=1"], (1, 3), [20, 40, 60, 80, 100], ("do", "cl"))      # p = 20 added (= full arm by construction, below 33 %)
    abl("ab12", ["--ab12_legitimize=1"], (1, 3), [20, 40, 60, 80, 100], ("do", "cl"))
    abl("ab10", ["--ab10_false_keys=1", "--ab_compromise_model=1"], (1, 2, 3), [20, 40, 60, 80, 100], ("do", "cl"))   # CL twins: M11
    # p = 0 benign anchors of every ablated arm (M1 undefined, FPR and M6 defined)
    for name, flags in (("ab1", ["--enable_lrad_obu=0"]), ("ab4", ["--ab4_direct_compare=1"]), ("ab7", ["--enable_quarantine=0"]),
                        ("ab8", ["--ab8_single_rsu=1"]), ("ab9", ["--ab9_no_isolation=1"]), ("ab10", ["--ab10_false_keys=1"]),
                        ("ab12", ["--ab12_legitimize=1"])):
        for m in ("do", "cl"):
            j = J("ab", "benign", name, m, 0, 0, extra=flags); j["tag"] = f"ph_{name}_benign_{m}"; j["exp"] = "ab"; j["grp"] = "e1"; L.append(j)
    for rot in (1, 0):
        for a in (1, 2, 3, 4):
            for p in (40, 100):
                j = J("ab", cfg1(a, p), f"ab11rot{rot}", "cl", a, p, extra=["--ab11_reuse_probe=1", f"--enable_key_rotation={rot}"]); j["tag"] = f"ph_ab11rot{rot}_A{a}_p{p}_cl"; j["exp"] = "ab"; j["grp"] = "e1"; L.append(j)
    # ---- Lightweight PHANTOM (SOTA configuration): OBU mode only, HMAC-SHA3-512, no ML-DSA/STARK/LSTM/witness/quarantine. One detection-only twin
    # per full-arm detection-only run of Exp 1-5 (M1, M2, M6 come from it; M4 is undefined without quarantine).
    for j in [x for x in L if x["arm"] == "full" and x["mode"] == "do" and x["exp"] in ("e1", "e2", "e3", "e4", "e5")]:
        k = dict(j); k["arm"] = "light"; k["tag"] = j["tag"].replace("_full_do", "_light_do"); k["extra"] = [x for x in j["extra"] if x not in ("--enable_tap=1", "--enable_sfto=1")] + ["--lightweight_mode=1"]
        L.append(k)
    # ---- AB13 (S1 only, A1 CP): mobility-adjusted vs static threshold. Static cutoff = median of S1's own computed threshold over a benign run on the
    # 60 km/h trace (calibrated once, 2026-10-11: 84,999 samples, median 24.578 ms, p5 12.4, p95 36.7). Speeds 10, 60, 140 km/h x injected delays
    # 18, 21, 25 ms (the near-threshold band), each with the adaptive (full) and the static arm, detection only; M1/DR and M2 (TVR) per cell.
    # MOBIGUARD audit 2026-10-24 (supervisor): AB13 = vehicle delay attack, PAIRED design -- the adaptive S1 acts; the static cut-off (median of S1's own
    # threshold on benign 60 km/h runs, Falcon network: 285 ms) is evaluated on the same packets as a logged shadow alarm (bit 19, S1_STATIC); each
    # arm's delay family is credited with LSTM alarms only through its own S1/S2. Delays keep the old ratio to the cut-off (18/21/25 over 24.578 ms).
    for sp in (10, 40, 60, 70, 100, 130, 140, 150):
        for d in (209, 244, 290):
            j = J("ab", f"v{sp}_d{d}", "ab13", "do", 2, DEF_P, speed=sp, trace=f"mobility_urban_v{sp}.tcl", delay=d, extra=["--s1_shadow_static=0.285"])
            j["tag"] = f"ph_ab13p_v{sp}_d{d}_A2_do"; j["exp"] = "ab"; j["grp"] = "ab13"; L.append(j)
    return L

def main():
    ap = argparse.ArgumentParser(description=__doc__); ap.add_argument("--count", action="store_true"); ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--run", action="store_true"); ap.add_argument("--commit", default=None); ap.add_argument("--workers", type=int, default=12); a = ap.parse_args(); L = jobs()
    tags = [j["tag"] for j in L]; assert len(tags) == len(set(tags)), "duplicate tags"
    rl.save_manifest(L, REPO_MAN := Path(__file__).resolve().parent.parent / "docs" / "phantom_exp23" / "rerun" / "phantom_manifest.json")
    if a.count:
        from collections import Counter
        print("PHANTOM jobs:", len(L), dict(Counter(j["exp"] for j in L)), dict(Counter(j["mode"] for j in L))); return
    if a.smoke:
        sm = [j for j in L if j["tag"] == "ph_e5_A1_full_do"]; rl.run_jobs(sm, a.commit, workers=1); return
    if a.run: rl.run_jobs(L, a.commit, workers=a.workers)
if __name__ == "__main__": main()
