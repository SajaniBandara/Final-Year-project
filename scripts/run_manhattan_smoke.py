#!/usr/bin/env python3
import os, subprocess, glob
from pathlib import Path
NS3 = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35"; BIN = NS3 / "build/scratch/routing/routing"; RES = NS3 / "results_routing"
env = os.environ.copy(); env["LD_LIBRARY_PATH"] = str(NS3 / "build/lib") + ":" + env.get("LD_LIBRARY_PATH", "")
tag = "chk_manh_A1"
for f in glob.glob(str(RES / f"*_{tag}.*")): os.remove(f)
c = ["nice", "-n10", str(BIN), "--N_Vehicles=200", "--N_RSUs=64", "--N_Controllers=4", "--mobility_scenario=0", "--maxspeed=150", "--use_sumo_mobility=1",
     "--architecture=3", "--simTime=181", "--attack_number=1", "--attack_percentage=40", "--sim_seed=1", "--aux_logs=0", "--enable_lstm_inference=1",
     "--enable_lstm_cls=1", "--dw_mark_suspect=1", f"--run_tag={tag}", f"--mobility_trace_file={Path.home()}/ns3_g13/mobility/mobility_manhattan_N400_perm.tcl"]
r = subprocess.run(c, stdout=open("logs/chk/manh.log", "w"), stderr=subprocess.STDOUT, env=env); print("rc", r.returncode)
