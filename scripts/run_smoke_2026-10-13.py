#!/usr/bin/env python3
"""run_smoke_2026-10-13.py <commit> [workers]: the supervisor's smoke cells (2026-10-12 list), seeds 2 and 3, 181 s, nothing on seed 1.
R1 (crn), P1, P3 (two stages), P4/N1, H2, H5/N4, Y1. Tags sm_*. Stage 2 of P3 reads the benign S1STAT rows of stage 1."""
import json, glob, os, sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl, rerun_phantom as ph, rerun_vanguard as vg, rerun_nexus as nx, rerun_hydra as hy
REPO = Path(__file__).resolve().parent.parent
SEEDS = (2, 3); HF = (5, 6, 7, 8)
def seeded(j, s, tag=None):
    j["seed"] = s
    if tag: j["tag"] = tag
    return j
def stage1():
    L = []
    for s in SEEDS:
        for n in (280, 340, 400):                              # R1: before (as run) and after (crn + N=340 redraw), HF A5-A8 p40 detection only
            for a in HF:
                L.append(seeded(vg.J("sm", f"N{n}_A{a}_before_s{s}", "full", "do", a, 40, N=n, trace="mobility_urban_N400_perm.tcl"), s, f"vg_sm_N{n}_A{a}_before_s{s}_full_do"))
                tr = "mobility_urban_N400_perm340.tcl" if n == 340 else "mobility_urban_N400_perm.tcl"
                L.append(seeded(vg.J("sm", f"N{n}_A{a}_crn_s{s}", "full", "do", a, 40, N=n, trace=tr, extra=["--crn=1"]), s, f"vg_sm_N{n}_A{a}_crn_s{s}_full_do"))
        for ao in (10, 28, 46):                                # R1: AOEI points (crn, N = 200)
            r, dd = vg.aoei_point(ao / 100)
            for a in HF:
                L.append(seeded(vg.J("sm", f"aoei{ao}_A{a}_s{s}", "full", "do", a, 40, r, extra=[f"--hf_copy_div={dd}", "--crn=1"]), s, f"vg_sm_aoei{ao}_A{a}_s{s}_full_do"))
        for a in (1, 2):                                       # P1: delay 55 ms, p40 and p80, TAP rides
            for p in (40, 80):
                L.append(seeded(ph.J("sm", f"A{a}_p{p}_d55_s{s}", "full", "do", a, p, delay=55), s, f"ph_sm_A{a}_p{p}_d55_s{s}_full_do"))
        for sp in (10, 60, 140):                               # P3 stage 1: benign mean delay per speed
            L.append(seeded(ph.J("sm", f"ab13_benign_v{sp}_s{s}", "full", "do", 0, 0, speed=sp, trace=f"mobility_urban_v{sp}.tcl", extra=["--ev_diag=1"]), s, f"ph_sm_ab13_benign_v{sp}_s{s}_full_do"))
        L.append(seeded(ph.J("sm", f"A3_p40_N400_s{s}", "full", "do", 3, 40, N=400, trace="mobility_urban_N400_perm.tcl", extra=["--ev_log_util=1"]), s, f"ph_sm_A3_p40_N400_s{s}_full_do"))   # P4 cause
        for (cfgn, p, n) in (("p20", 20, 200), ("N400", 40, 400)):    # N1: NEXUS A3 Full, No-LSTM (SFTO rides in Full)
            for arm in ("full", "nolstm"):
                ex = nx.LAYER["nolstm"] if arm == "nolstm" else []
                j = nx.J("sm", f"A3_{cfgn}_s{s}", arm, "do", 3, p, n, extra=ex); L.append(seeded(j, s))
        for a in HF:                                           # H2: closed loop, full (suspension on) vs AB1
            for arm, ex in (("full", []), ("ab1", ["--enable_lrad_obu=0"])):
                L.append(seeded(vg.J("sm", f"A{a}_p40_s{s}", arm, "cl", a, 40, extra=ex), s, f"vg_sm_A{a}_p40_s{s}_{arm}_cl"))
        L.append(seeded(vg.J("sm", f"A5_p100_s{s}", "full", "cl", 5, 100), s, f"vg_sm_A5_p100_s{s}_full_cl"))          # H5
        for a in (5, 6):                                       # N4
            L.append(seeded(nx.J("sm", f"A{a}_N100_s{s}", "full", "cl", a, 40, 100), s))
        for a in (1, 3, 5, 7):                                 # Y1
            for cfg in ("compromise", "both"):
                j = hy.J(cfg, a, 40); L.append(seeded(j, s, f"hy_sm_{cfg}_A{a}_p40_s{s}"))
    assert len({j["tag"] for j in L}) == len(L)
    return L
def stage2():
    R = rl.RES; means = {}
    for sp in (10, 60, 140):
        d = n = 0.0
        for s in SEEDS:
            f = glob.glob(str(R / f"events_Attack*_ph_sm_ab13_benign_v{sp}_s{s}_full_do.csv"))
            if not f: continue
            for l in open(f[0]):
                p = l.rstrip().split(",", 3)
                if len(p) == 4 and p[2] == "S1STAT" and int(p[0]) >= 45:
                    a, b, c = p[3].split(":"); d += float(a); n += float(c)
        means[sp] = d / n if n else None
    print("benign mean per-hop delay (ms):", means, flush=True)
    cutoff = 24.578
    excess = cutoff - means[60]
    L = []
    for sp in (10, 60, 140):
        dl = max(1, round(means[sp] + excess))
        for s in SEEDS:
            for lab, ex in (("adaptive", []), ("static", ["--s1_static_threshold=0.024578"])):
                L.append(seeded(ph.J("sm", f"ab13_v{sp}_{lab}_s{s}", "full", "do", 1, 40, speed=sp, trace=f"mobility_urban_v{sp}.tcl", delay=dl, extra=ex + ["--ev_diag=1"]), s, f"ph_sm_ab13_v{sp}_{lab}_s{s}_do"))
    json.dump(dict(means_ms=means, cutoff_ms=cutoff, excess_ms=excess), open(REPO / "docs" / "phantom_exp23" / "rerun" / "ab13_redesign_calibration.json", "w"), indent=1)
    return L
if __name__ == "__main__":
    commit = sys.argv[1]; w = int(sys.argv[2]) if len(sys.argv) > 2 else 16
    L1 = stage1(); print(len(L1), "stage 1 jobs", flush=True)
    rl.save_manifest(L1, REPO / "docs" / "smoke_2026-10-13_manifest.json")
    rl.run_jobs(L1, commit, workers=w)
    L2 = stage2(); print(len(L2), "stage 2 jobs (AB13)", flush=True)
    rl.run_jobs(L2, commit, workers=w)
    print("SMOKE ALL DONE", flush=True)
