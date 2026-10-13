#!/usr/bin/env python3
"""run_held_items.py <commit> [workers]: supervisor 2026-10-12 item 2 and 3, under the HF suspension-off setting.
 AB6 (witness penalty off) and full at A7 p20 and p40 on seeds 2 and 3 (detection only);
 benign N = 340 on seeds 2 and 3 (two other flow draws), plus N = 280 and N = 400 on the same seeds as comparators."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl, rerun_vanguard as vg
L = []
for seed in (2, 3):
    for p in (20, 40):
        for arm, extra in (("full", []), ("ab6", ["--enable_witness_mechanism=0"])):
            j = vg.J("g4", f"A7_p{p}_s{seed}", arm, "do", 7, p, extra=extra + ["--ev_diag=1"]); j["seed"] = seed; j["tag"] = f"vg_g4_A7_p{p}_s{seed}_{arm}_do"; L.append(j)
    for n in (340, 280, 400):
        j = vg.J("g4", f"N{n}_benign_s{seed}", "full", "do", 0, 0, N=n, trace="mobility_urban_N400_perm.tcl"); j["seed"] = seed; j["tag"] = f"vg_g4_N{n}_benign_s{seed}_full_do"; L.append(j)
assert len({j["tag"] for j in L}) == len(L)
print(len(L), "jobs", flush=True)
rl.save_manifest(L, Path(__file__).resolve().parent.parent / "docs" / "vanguard_hf" / "vanguard_held_items_manifest.json")
rl.run_jobs(L, sys.argv[1], workers=int(sys.argv[2]) if len(sys.argv) > 2 else 12)
