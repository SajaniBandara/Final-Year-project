#!/usr/bin/env python3
"""run_ctrlpen_test.py -- active-HF per-copy controller penalty old (1) vs paper (0): A5/A6, CL, p40, seeds 2,3, 181 s."""
import os, subprocess, glob
from pathlib import Path
NS3 = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35"; BIN = NS3 / "build/scratch/routing/routing"; RES = NS3 / "results_routing"
env = os.environ.copy(); env["LD_LIBRARY_PATH"] = str(NS3 / "build/lib") + ":" + env.get("LD_LIBRARY_PATH", "")
ps = []
for a in (5, 6):
    for s in (2, 3):
        for old in (1, 0):
            tag = f"cp{old}_A{a}_s{s}"
            for f in glob.glob(str(RES / f"*_{tag}.*")): os.remove(f)
            c = ["nice", "-n10", str(BIN), "--N_Vehicles=200", "--N_RSUs=64", "--N_Controllers=4", "--mobility_scenario=0", "--maxspeed=150",
                 "--use_sumo_mobility=1", "--architecture=3", "--simTime=181", f"--attack_number={a}", "--attack_percentage=40", f"--sim_seed={s}",
                 f"--run_tag={tag}", "--aux_logs=0", "--enable_lstm_inference=1", "--enable_lstm_cls=1", "--enable_quarantine_enforcement=1",
                 "--witness_f=1", "--witness_window=10", f"--hf_ctrl_penalty_per_copy={old}"]
            ps.append(subprocess.Popen(c, stdout=open(f"logs/bf/{tag}.log", "w"), stderr=subprocess.STDOUT, env=env))
print("rc", [p.wait() for p in ps])
