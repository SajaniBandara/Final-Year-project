#!/usr/bin/env python3
"""feature_p99.py -- NEXUS N3 No-LSTM substitute thresholds: the global (all RSUs pooled) 99th percentile of each of the eleven LSTM input features on
BENIGN validation runs (seeds 2 and 3, after the 45 s warm-up), in the log1p-transformed feature space the detector compares in.
Output lstm_pipeline/feature_p99.json {"p99": [11 numbers], "features": [...], "source": ...}. Same benign baseline the LSTM thresholds use."""
import csv, glob, json, math, sys
from pathlib import Path
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing/lstm_training"
OUT = Path(__file__).resolve().parent.parent / "lstm_pipeline" / "feature_p99.json"
COLS = ["delta_t", "lambda_PI", "U_TCAM", "zkp_delay_fail", "zkp_hop_fail", "rho", "v_bar", "d_div", "a_tp", "r_anom", "delta_t_exceeded"]
LOG1P = {"d_div", "a_tp", "r_anom"}
def main(seeds=(2, 3), warm=45):
    vals = {c: [] for c in COLS}
    for s in seeds:
        for f in glob.glob(str(RES / "RSU_*" / f"Attack0_0_seed{s}.csv")):
            with open(f) as fh:
                for r in csv.DictReader(fh):
                    if int(float(r["cycle"])) < warm: continue
                    for c in COLS:
                        x = float(r[c]); vals[c].append(math.log1p(max(x, 0.0)) if c in LOG1P else x)
    p99 = []
    for c in COLS:
        v = sorted(vals[c]); p99.append(v[min(len(v) - 1, int(0.99 * len(v)))])
    json.dump(dict(p99=p99, features=COLS, source=f"benign seeds {list(seeds)}, cycles >= {warm}, n={len(vals[COLS[0]])}"), open(OUT, "w"), indent=1)
    print(dict(zip(COLS, [round(x, 6) for x in p99])), "n", len(vals[COLS[0]]))
if __name__ == "__main__": main()
