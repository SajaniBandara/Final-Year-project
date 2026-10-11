#!/usr/bin/env python3
"""rerun_corrections.py <phantom|vanguard> <commit> <workers> -- the jobs added or changed by the 2026-10-11 deviation corrections:
 PHANTOM : jobs whose tag has no rc file yet (AB13 extra speeds, p = 0 and p = 20 ablation points);
 VANGUARD: the same new tags, plus every A5/A7 ablation arm and the A5/A7 full closed-loop runs (controller-compromise model now applied)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl
paper, commit, workers = sys.argv[1], sys.argv[2], int(sys.argv[3])
mod = __import__("rerun_phantom" if paper == "phantom" else "rerun_vanguard")
new = lambda j: not (rl.RES / f"rc_{j['tag']}.txt").exists()
def hit(j):
    if new(j): return True
    if paper == "vanguard" and j["attack"] in (5, 7) and (j["arm"].startswith("ab") or (j["arm"] == "full" and j["mode"] == "cl")): return True
    return False
sel = [j for j in mod.jobs() if hit(j)]
print(len(sel), "jobs selected", flush=True)
rl.run_jobs(sel, commit, workers=workers)
