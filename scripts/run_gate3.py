#!/usr/bin/env python3
"""run_gate3.py -- supervisor gate 2026-10-12 (attribution rebuild): seeds 2 and 3, A1 A2 A4 A6 A7 at p20 and p40, detection only and closed loop,
full arm plus AB1 (and AB6 for the HF variants) and TAP (A1, A2). --ev_diag=1 adds the S1D/S1C/S4SRC rows used to list accused / delayer / confirmed.
usage: run_gate3.py <commit> [workers] [--count]"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl, rerun_phantom as ph, rerun_vanguard as vg

def jobs():
    L = []
    ONLY = {"A1", "A6", "A7"}   # round 2 (after the LSTM-escalation fix): A2 full only, A4 passed in round 1
    for seed in (2, 3):
        for p in (20, 40):
            for a in (1, 2, 4):
                if a == 4 or (a == 2 and False): continue
                for arm, mode, extra in (("full", "do", []), ("full", "cl", []), ("ab1", "do", ["--enable_lrad_obu=0"]), ("ab1", "cl", ["--enable_lrad_obu=0"]),
                                         ("tap", "do", [])):
                    if arm == "tap" and a == 4: continue
                    j = ph.J("g3", f"A{a}_p{p}_s{seed}", arm, mode, a, p, extra=extra + ["--ev_diag=1"]); j["seed"] = seed; L.append(j)
            for a in (6, 7):
                for arm, mode, extra in (("full", "do", []), ("full", "cl", []), ("ab1", "do", ["--enable_lrad_obu=0"]), ("ab1", "cl", ["--enable_lrad_obu=0"]),
                                         ("ab6", "do", ["--enable_witness_mechanism=0"]), ("ab6", "cl", ["--enable_witness_mechanism=0"])):
                    j = vg.J("g3", f"A{a}_p{p}_s{seed}", arm, mode, a, p, extra=extra + ["--ev_diag=1"]); j["seed"] = seed; j["tag"] = "vg_" + j["tag"][3:]; L.append(j)
    import os
    if os.environ.get("GATE_ROUND3"): L = [j for j in L if not (j["arm"] in ("tap", "ab6") or (j["arm"] == "ab1" and j["mode"] == "cl"))]
    tags = [j["tag"] for j in L]; assert len(tags) == len(set(tags))
    return L

if __name__ == "__main__":
    L = jobs(); print(len(L), "jobs")
    if "--count" in sys.argv: sys.exit()
    rl.save_manifest(L, Path(__file__).resolve().parent.parent / "docs" / "gate3" / "gate3_manifest.json")
    rl.run_jobs(L, sys.argv[1], workers=int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 12, logdir=Path(__file__).resolve().parent.parent / "logs" / "gate3")
