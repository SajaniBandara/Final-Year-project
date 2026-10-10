#!/usr/bin/env python3
"""rerun_failed.py <phantom|vanguard> <commit> [workers] -- re-run only the jobs whose rc file is non-zero (after a fix to a script the simulator calls)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl
paper, commit = sys.argv[1], sys.argv[2]; workers = int(sys.argv[3]) if len(sys.argv) > 3 else 4
mod = __import__("rerun_phantom" if paper == "phantom" else "rerun_vanguard")
bad = []
for j in mod.jobs():
    f = rl.RES / f"rc_{j['tag']}.txt"
    if f.exists() and f.read_text().strip() != "0": bad.append(j)
print(len(bad), "failed jobs to rerun:", [j["tag"] for j in bad][:5], "...", flush=True)
rl.run_jobs(bad, commit, workers=workers)
