#!/usr/bin/env python3
"""run_chk2.py -- checks for the 2026-10-11 corrections, seeds 2,3 where a choice is made (seed 1 never decides).
 (1) ctrl: A5/A7 p40 detection-only with and without --ab_compromise_model (the model must not move the full arm's detection)
 (2) fade: eFADE on A5-A8 p40 with and without --fade_refresh_path
 (3) hold: A1/A2 p40 full and AB1, with and without --enable_local_quarantine (detection-only and closed loop)"""
import os, subprocess, glob, sys
from pathlib import Path
NS3 = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35"; BIN = NS3 / "build/scratch/routing/routing"; RES = NS3 / "results_routing"
env = os.environ.copy(); env["LD_LIBRARY_PATH"] = str(NS3 / "build/lib") + ":" + env.get("LD_LIBRARY_PATH", "")
base = ["--N_Vehicles=200", "--N_RSUs=64", "--N_Controllers=4", "--mobility_scenario=0", "--maxspeed=150", "--use_sumo_mobility=1", "--architecture=3",
        "--simTime=181", "--attack_percentage=40", "--aux_logs=0", "--witness_f=1", "--witness_window=10"]
LR = ["--enable_lstm_inference=1", "--enable_lstm_cls=1"]
J = {}
for s in (2, 3):
    for a in (5, 7):
        for cm in (0, 1): J[f"c2_ctrl{cm}_A{a}_s{s}"] = (a, s, LR + [f"--ab_compromise_model={cm}"])
    for a in (5, 6, 7, 8):
        for fr in (0, 1): J[f"c2_fade{fr}_A{a}_s{s}"] = (a, s, ["--enable_lrad_obu=0", "--enable_lrad_rsu=0", f"--fade_refresh_path={fr}"])
for s in (2, 3):
    for a in (1, 2):
        for lq in (0, 1):
            for arm, fl in (("full", []), ("ab1", ["--enable_lrad_obu=0"])):
                for m, mf in (("do", ["--enable_quarantine_enforcement=0"]), ("cl", ["--enable_quarantine_enforcement=1"])):
                    J[f"c2_hold{lq}_{arm}_A{a}_s{s}_{m}"] = (a, s, LR + ["--dw_mark_suspect=1", f"--enable_local_quarantine={lq}"] + fl + mf)
tags = list(J)
if len(sys.argv) > 1: tags = [t for t in tags if sys.argv[1] in t]
def run(batch):
    ps = []
    for t in batch:
        a, s, ex = J[t]
        for f in glob.glob(str(RES / f"*_{t}.*")): os.remove(f)
        c = ["nice", "-n10", str(BIN)] + base + [f"--attack_number={a}", f"--sim_seed={s}", f"--run_tag={t}"] + ex
        ps.append((t, subprocess.Popen(c, stdout=open(f"logs/chk/{t}.log", "w"), stderr=subprocess.STDOUT, env=env)))
    return {t: p.wait() for t, p in ps}
rc = {}
for i in range(0, len(tags), 16): rc.update(run(tags[i:i + 16]))
print("rc nonzero:", {t: r for t, r in rc.items() if r != 0}, "n", len(rc))
