#!/usr/bin/env python3
"""Speed-aware per-RSU LSTM head thresholds from the 'cal' stage (benign, six speed limits, seeds 2,3, cycles >= 45). Same rule as the per-map calibration:
theta = max(0.05, p99 of P(attack)) over an RSU's benign windows, here within each speed bin. Speed = mean v_bar (m/s) over the LSTM's 10-cycle window,
exactly what the simulator computes, averaged over the cycles with at least one vehicle in coverage (empty windows keep the RSU's current cut-off). Bins: 6, edges = pooled sixths of that speed over all benign windows (taken from the data, not chosen).
A bin with < 100 benign windows for an RSU uses that RSU's p99 over all speeds; an RSU with no occupied window keeps its current cut-off."""
import csv, glob
from collections import deque
A = "/home/sdvn_hidden_attacks/audit_mobiguard"; RES = A + "/ns-3.35/results_routing/lstm_training"
ALPHA, FLOOR, MINN, B, W = 0.01, 0.05, 100, 6, 10
rows = {}   # rsu -> list of (speed, score)
for r in range(64):
    for f in glob.glob(f"{RES}/RSU_{r}/Attack0_0_seed*_cs_cal_v*_s*.csv"):
        win = deque(maxlen=W)
        for row in csv.DictReader(open(f)):
            win.append(float(row["v_bar"]) if float(row["rho"]) > 0 else None)   # empty coverage: v_bar is a 14 m/s placeholder, not a speed
            occ = [x for x in win if x is not None]
            if int(float(row["cycle"])) >= 45 and occ: rows.setdefault(r, []).append((sum(occ) / len(occ), float(row["lstm_anomaly_score"])))
allspeed = sorted(s for v in rows.values() for s, _ in v)
edges = [allspeed[int(len(allspeed) * k / B)] for k in range(1, B)]
q = lambda v: max(FLOOR, sorted(v)[min(len(v) - 1, int((1 - ALPHA) * len(v)))]) if v else 0.5
import json
CUR = json.load(open(A + "/repo/lstm_pipeline/cls_theta.json"))["per_rsu_threshold"]   # RSUs that never see a vehicle keep their current cut-off
with open(A + "/clsspeed/cls_theta_speed.txt", "w") as out:
    out.write("edges " + " ".join(f"{e:.4f}" for e in edges) + "\n")
    fb = 0
    for r in range(64):
        v = rows.get(r, []); allq = q([sc for _, sc in v]) if v else float(CUR[str(r)]); th = []
        for b in range(B):
            lo = edges[b - 1] if b else -1e9; hi = edges[b] if b < B - 1 else 1e9
            bv = [sc for sp, sc in v if lo <= sp < hi]
            th.append(q(bv) if len(bv) >= MINN else allq); fb += len(bv) < MINN
        out.write(f"{r} " + " ".join(f"{t:.4f}" for t in th) + "\n")
print("windows", len(allspeed), "edges (m/s)", [round(e, 2) for e in edges], "fallback bins", fb, "of", 64 * B)
import statistics
T = [list(map(float, l.split()[1:])) for l in open(A + "/clsspeed/cls_theta_speed.txt").read().splitlines()[1:]]
print("median threshold per bin:", [round(statistics.median(t[b] for t in T), 3) for b in range(B)])
