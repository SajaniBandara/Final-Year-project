#!/usr/bin/env python3
"""run_chk.py -- one 181 s detection-only check run per new switch (2026-10-11 fixes). tags chk_*"""
import os, subprocess, glob
from pathlib import Path
NS3 = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35"; BIN = NS3 / "build/scratch/routing/routing"; RES = NS3 / "results_routing"
env = os.environ.copy(); env["LD_LIBRARY_PATH"] = str(NS3 / "build/lib") + ":" + env.get("LD_LIBRARY_PATH", "")
base = ["--N_Vehicles=200", "--N_RSUs=64", "--N_Controllers=4", "--mobility_scenario=0", "--maxspeed=150", "--use_sumo_mobility=1", "--architecture=3",
        "--simTime=181", "--attack_percentage=40", "--sim_seed=1", "--aux_logs=0", "--enable_lstm_inference=1", "--enable_lstm_cls=1",
        "--witness_f=1", "--witness_window=10", "--enable_quarantine_enforcement=0"]
J = {"chk_full_A5": (5, []), "chk_ab4hop_A5": (5, ["--ab4_hop_direct=1"]), "chk_ab4old_A5": (5, ["--enable_stark_hop=0"]),
     "chk_ab7_A1": (1, ["--enable_quarantine=0", "--dw_mark_suspect=1"]), "chk_full_A1": (1, ["--dw_mark_suspect=1"]),
     "chk_light_A1": (1, ["--lightweight_mode=1", "--dw_mark_suspect=1"]),
     "chk_div0_A5": (5, ["--hf_copy_div=0.0"]), "chk_div1_A5": (5, ["--hf_copy_div=1.0"])}
ps = []
for tag, (a, extra) in J.items():
    for f in glob.glob(str(RES / f"*_{tag}.*")): os.remove(f)
    c = ["nice", "-n10", str(BIN)] + base + [f"--attack_number={a}", f"--run_tag={tag}"] + extra
    ps.append((tag, subprocess.Popen(c, stdout=open(f"logs/chk/{tag}.log", "w"), stderr=subprocess.STDOUT, env=env)))
print("rc", {t: p.wait() for t, p in ps})
