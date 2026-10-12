#!/usr/bin/env python3
"""run_rb_test.py <commit>: baselines riding inside the full run (TAP / SFTO / eFADE) vs their isolated arms, and the eFADE adaptation on its built-for case."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl, rerun_phantom as ph, rerun_vanguard as vg
L = []
for a, p in ((1, 40), (2, 40)):
    j = ph.J("rb", f"A{a}_p{p}_s2", "full", "do", a, p, extra=["--enable_tap=1", "--ev_diag=1"]); j["seed"] = 2; L.append(j)
for a, p in ((5, 20), (6, 40), (7, 20), (8, 40)):
    j = vg.J("rb", f"A{a}_p{p}_s2", "full", "do", a, p, extra=["--ride_baselines=1"]); j["seed"] = 2; j["tag"] = "vg_" + j["tag"][3:]; L.append(j)   # eFADE inside
    j = vg.J("rb", f"A{a}_p{p}_s2", "efade", "do", a, p); j["seed"] = 2; j["tag"] = "vg_" + j["tag"][3:]; L.append(j)                          # isolated, adapted
rl.run_jobs(L, sys.argv[1], workers=12, logdir=Path(__file__).resolve().parent.parent / "logs" / "gate3")
