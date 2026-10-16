#!/usr/bin/env python3
"""run_build2.py <stage> <commit> [workers]: Build 2 (supervisor 2026-10-16).
 stage cal   : S1 baseline calibration runs, benign, six speed traces x seeds 2,3, --ev_diag (S1CAL rows) -> calibrate_s1_baseline.py
 stage smoke : benign N = 100..400 (S4 false-alarm rate per N); A1/A2 p40 at 10, 60, 140 km/h with the AB13 static arm; A3/A4 p40 at 3.2, 10, 20 pkt/s; Hydra A1/A3 p40 compromise only vs both.
Seeds 2 and 3, 181 s, nothing on seed 1. Tags b2_*."""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl, rerun_phantom as ph, rerun_hydra as hy
REPO = Path(__file__).resolve().parent.parent
SEEDS = (2, 3); SPEEDS = (10, 40, 70, 100, 130, 150)
def S(j, s, tag): j["seed"] = s; j["tag"] = tag; return j
def cal():
    return [S(ph.J("b2", f"s1cal_v{sp}_s{s}", "full", "do", 0, 0, speed=sp, trace=f"mobility_urban_v{sp}.tcl", extra=["--ev_diag=1"]), s, f"ph_b2_s1cal_v{sp}_s{s}_full_do") for sp in SPEEDS for s in SEEDS]
def smoke(static_cutoff_s):
    L = []
    for s in SEEDS:
        for n in (100, 160, 220, 280, 340, 400):
            L.append(S(ph.J("b2", f"N{n}_benign_s{s}", "full", "do", 0, 0, N=n, trace="mobility_urban_N400_perm.tcl", extra=["--ev_diag=1"]), s, f"ph_b2_N{n}_benign_s{s}_full_do"))
        for a in (1, 2):
            for sp in (10, 60, 140):
                for lab, ex in (("adaptive", []), ("static", [f"--s1_static_threshold={static_cutoff_s:.6f}"])):
                    L.append(S(ph.J("b2", f"A{a}_v{sp}_{lab}_s{s}", "full", "do", a, 40, speed=sp, trace=f"mobility_urban_v{sp}.tcl", extra=ex), s, f"ph_b2_A{a}_v{sp}_{lab}_s{s}_do"))
        for a in (3, 4):
            for rate in (3.2, 10, 20):
                L.append(S(ph.J("b2", f"A{a}_r{rate}_s{s}", "full", "do", a, 40, extra=[f"--attack_rate_pps={rate}"]), s, f"ph_b2_A{a}_r{str(rate).replace('.', 'p')}_s{s}_full_do"))
        for a in (1, 3):
            for cfg in ("compromise", "both"):
                L.append(S(hy.J(cfg, a, 40), s, f"hy_b2_{cfg}_A{a}_p40_s{s}"))
    assert len({j["tag"] for j in L}) == len(L); return L
if __name__ == "__main__":
    stage, commit = sys.argv[1], sys.argv[2]; w = int(sys.argv[3]) if len(sys.argv) > 3 else 20
    if stage == "cal": L = cal()
    else:
        cutoff = json.load(open(REPO / "docs/calibration/s1_static_cutoff.json"))["cutoff_s"]; L = smoke(cutoff)
    print(len(L), "jobs", flush=True)
    rl.save_manifest(L, REPO / "docs" / f"build2_{stage}_manifest.json"); rl.run_jobs(L, commit, workers=w); print("STAGE ALL DONE", flush=True)
