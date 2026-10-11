#!/usr/bin/env python3
"""run_diag.py <name:attack:seed:p> ... -- detection-only 181 s runs with --ev_diag=1 for the attribution audit. tags dg_<name>."""
import os, subprocess, glob, sys
from pathlib import Path
NS3 = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35"; BIN = NS3 / "build/scratch/routing/routing"; RES = NS3 / "results_routing"
env = os.environ.copy(); env["LD_LIBRARY_PATH"] = str(NS3 / "build/lib") + ":" + env.get("LD_LIBRARY_PATH", "")
base = ["--N_Vehicles=200", "--N_RSUs=64", "--N_Controllers=4", "--mobility_scenario=0", "--maxspeed=150", "--use_sumo_mobility=1", "--architecture=3", "--simTime=181",
        "--aux_logs=0", "--ev_diag=1", "--ev_log_util=1", "--enable_lstm_inference=1", "--enable_lstm_cls=1", "--witness_f=1", "--witness_window=10", "--dw_mark_suspect=1"]
ps = []
for spec in sys.argv[1:]:
    name, a, seed, p = spec.split(":"); tag = f"dg_{name}"
    for f in glob.glob(str(RES / f"*_{tag}.*")): os.remove(f)
    c = ["nice", "-n10", str(BIN)] + base + [f"--sim_seed={seed}", f"--attack_percentage={p}", f"--run_tag={tag}"] + ([f"--attack_number={a}"] if a != "0" else [])
    os.makedirs("logs/diag", exist_ok=True)
    ps.append((tag, subprocess.Popen(c, stdout=open(f"logs/diag/{tag}.log", "w"), stderr=subprocess.STDOUT, env=env)))
print({t: p.wait() for t, p in ps})
