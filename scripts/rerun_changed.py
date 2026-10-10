#!/usr/bin/env python3
"""rerun_changed.py <phantom|vanguard> <commit> <workers> -- the jobs affected by the 2026-10-11 fixes (supervisor: AB4/AB7 rerun, apply the
recommended fixes): AB4 (hop substitute) and AB7 (trust keeps updating) arms, AB1/AB10 closed-loop twins, Lightweight arm, Exp 2 at p = 60 %, and
VANGUARD Exp 4 (d_div axis). Everything else stays on its earlier tag."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl
paper, commit, workers = sys.argv[1], sys.argv[2], int(sys.argv[3])
mod = __import__("rerun_phantom" if paper == "phantom" else "rerun_vanguard")
def hit(j):
    if j["arm"] == "light": return True
    if j["arm"] == "ab7": return True
    if j["arm"] == "ab4" and paper == "vanguard": return True
    if j["arm"] in ("ab1", "ab10") and j["mode"] == "cl": return True
    if j["exp"] == "e2" and j["attack"] != 0: return True
    if j["exp"] == "e4" and paper == "vanguard": return True
    return False
sel = [j for j in mod.jobs() if hit(j)]
print(len(sel), "jobs selected", flush=True)
rl.run_jobs(sel, commit, workers=workers)
