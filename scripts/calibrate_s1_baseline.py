#!/usr/bin/env python3
"""calibrate_s1_baseline.py -- S1 baseline (Build 2, C1): delta_bar = delta_0 + alpha_rho * rho + alpha_v * v_bar with all coefficients >= 0, fitted by non-negative least squares on benign
validation seeds 2 and 3 over the six speed traces (10, 40, 70, 100, 130, 150 km/h), post warm-up, one row per RSU and cycle (S1CAL rows: density, mean speed m/s, cycle-mean forwarding delay ms).
Writes docs/calibration/s1_baseline_nnls.json. usage: calibrate_s1_baseline.py [tag_template]  (default ph_cal2_s1_v{sp}_s{s})"""
import glob, json, sys
from pathlib import Path
import numpy as np
from scipy.optimize import nnls
REPO = Path(__file__).resolve().parent.parent
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
TPL = sys.argv[1] if len(sys.argv) > 1 else "ph_cal2_s1_v{sp}_s{s}"
rows = []
for sp in (10, 40, 70, 100, 130, 150):
    for s in (2, 3):
        f = glob.glob(str(RES / f"events_Attack*_{TPL.format(sp=sp, s=s)}.csv"))
        if not f: raise SystemExit("missing " + TPL.format(sp=sp, s=s))
        for l in open(f[0]):
            p = l.rstrip().split(",", 3)
            if len(p) == 4 and p[2] == "S1CAL" and int(p[0]) >= 45:
                a, b, c = p[3].split(":"); rows.append((sp, float(a), float(b), float(c)))
A = np.array(rows); X = np.column_stack([np.ones(len(A)), A[:, 1], A[:, 2]]); y = A[:, 3]
coef, rn = nnls(X, y); pred = X @ coef; r2 = 1 - ((y - pred) ** 2).sum() / ((y - y.mean()) ** 2).sum()
ols = np.linalg.lstsq(X, y, rcond=None)[0]
per = {int(sp): dict(n=int((A[:, 0] == sp).sum()), mean_delay_ms=float(y[A[:, 0] == sp].mean()), mean_v=float(A[A[:, 0] == sp, 2].mean()), mean_rho=float(A[A[:, 0] == sp, 1].mean())) for sp in sorted(set(A[:, 0]))}
out = dict(rule="non-negative least squares, benign validation seeds 2,3, six speed traces, post warm-up", n_rows=len(A), delta0_ms=float(coef[0]), alpha_rho_ms_per_vehicle=float(coef[1]), alpha_vlin_ms_per_mps=float(coef[2]),
           delta0_s=float(coef[0]) / 1000, alpha_rho_s=float(coef[1]) / 1000, alpha_vlin_s=float(coef[2]) / 1000, R2=float(r2), ols_unconstrained=[float(x) for x in ols], per_speed=per)
(REPO / "docs" / "calibration").mkdir(exist_ok=True); json.dump(out, open(REPO / "docs/calibration/s1_baseline_nnls.json", "w"), indent=1); print(json.dumps(out, indent=1))
