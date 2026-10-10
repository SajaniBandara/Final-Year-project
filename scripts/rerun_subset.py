#!/usr/bin/env python3
"""rerun_subset.py <phantom|vanguard> <commit> <workers> --attacks 5,6 --modes cl [--arms ab4,ab7 ...]: re-run a filtered subset of a paper's manifest."""
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl
ap = argparse.ArgumentParser(); ap.add_argument("paper"); ap.add_argument("commit"); ap.add_argument("workers", type=int)
ap.add_argument("--attacks", default=""); ap.add_argument("--modes", default=""); ap.add_argument("--arms", default="")
a = ap.parse_args()
mod = __import__("rerun_phantom" if a.paper == "phantom" else "rerun_vanguard")
att = {int(x) for x in a.attacks.split(",") if x}; modes = {x for x in a.modes.split(",") if x}; arms = {x for x in a.arms.split(",") if x}
sel = [j for j in mod.jobs() if (not att or j["attack"] in att) and (not modes or j["mode"] in modes) and (not arms or j["arm"] in arms)]
print(len(sel), "jobs selected", flush=True)
rl.run_jobs(sel, a.commit, workers=a.workers)
