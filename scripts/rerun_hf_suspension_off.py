#!/usr/bin/env python3
"""rerun_hf_suspension_off.py <commit> [workers]: rerun every VANGUARD-HF detection-only job that ran with local suspension ON (supervisor 2026-10-12).
The 175 jobs started after the wrapper went in (results_routing/local_suspension_off.log) already ran with it off and are kept."""
import json, os, sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl, rerun_vanguard as vg
R = rl.RES
off = set(re.findall(r"--run_tag=([A-Za-z0-9_.]+)", (R / "local_suspension_off.log").read_text()))
J = [j for j in vg.jobs() if j["mode"] == "do" and j["tag"] not in off]
print(len(J), "detection-only jobs to rerun (of", sum(1 for j in vg.jobs() if j["mode"] == "do"), ")", flush=True)
for j in J:
    for f in R.glob(f"rc_{j['tag']}.txt"): f.unlink()
if "--count" not in sys.argv:
    rl.save_manifest(J, Path(__file__).resolve().parent.parent / "docs" / "vanguard_hf" / "vanguard_rerun_suspension_off_manifest.json")
    rl.run_jobs(J, sys.argv[1], workers=int(sys.argv[2]) if len(sys.argv) > 2 else 20)
