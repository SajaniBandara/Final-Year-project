#!/usr/bin/env python3
"""calibrate_manhattan.py -- per-RSU classification-head thresholds for the Manhattan trace, by the paper's own rule: the 99th percentile (alpha 0.01,
floor 0.05) of the head's P(attack) over each RSU's BENIGN validation windows (seeds 2 and 3, cycles >= 45). Model, features and every other threshold
stay as frozen on Los Angeles; only the per-RSU cut-offs are re-derived on the new trace. Output lstm_pipeline/cls_theta_manhattan.json.
  run  : two benign Manhattan runs with --training=1 (the in-simulation head score is logged per RSU and cycle), then the quantiles.
usage: calibrate_manhattan.py [--run] [--analyse]"""
import argparse, csv, glob, json, os, subprocess
from pathlib import Path
REPO = Path(__file__).resolve().parent.parent
NS3 = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35"; BIN = NS3 / "build/scratch/routing/routing"; RES = NS3 / "results_routing"
TRACE = Path.home() / "ns3_g13/mobility/mobility_manhattan_N400_perm.tcl"
def run():
    env = os.environ.copy(); env["LD_LIBRARY_PATH"] = str(NS3 / "build/lib") + ":" + env.get("LD_LIBRARY_PATH", "")
    ps = []
    for s in (2, 3):
        tag = f"manh_cal_s{s}"
        for f in glob.glob(str(RES / f"*{tag}*")) + glob.glob(str(RES / f"lstm_training/RSU_*/*{tag}*")): os.remove(f)
        c = ["nice", "-n10", str(BIN), "--N_Vehicles=200", "--N_RSUs=64", "--N_Controllers=4", "--mobility_scenario=0", "--maxspeed=150", "--use_sumo_mobility=1",
             "--architecture=3", "--simTime=181", "--attack_percentage=0", f"--sim_seed={s}", f"--run_tag={tag}", "--aux_logs=0", "--training=1",
             "--enable_lstm_inference=1", "--enable_lstm_cls=1", f"--mobility_trace_file={TRACE}"]
        ps.append(subprocess.Popen(c, stdout=open(REPO / "logs" / f"{tag}.log", "w"), stderr=subprocess.STDOUT, env=env))
    print("rc", [p.wait() for p in ps])
def analyse(alpha=0.01, floor=0.05, warm=45):
    theta, n_all = {}, 0
    for r in range(64):
        v = []
        for s in (2, 3):
            for f in glob.glob(str(RES / f"lstm_training/RSU_{r}/Attack0_0_seed{s}*manh_cal_s{s}*.csv")):
                with open(f) as fh:
                    for row in csv.DictReader(fh):
                        if int(float(row["cycle"])) >= warm: v.append(float(row["lstm_anomaly_score"]))
        v.sort(); n_all += len(v)
        theta[str(r)] = max(floor, v[min(len(v) - 1, int((1 - alpha) * len(v)))]) if v else 0.5
    out = dict(per_rsu_threshold=theta, alpha=alpha, floor=floor, rule="theta_k = max(floor, quantile_{1-alpha}(P(attack) over benign validation windows of RSU k))",
               source="Manhattan benign validation seeds 2,3, cycles >= 45", n_windows=n_all, generated="calibrate_manhattan.py")
    json.dump(out, open(REPO / "lstm_pipeline" / "cls_theta_manhattan.json", "w"), indent=1)
    vals = sorted(theta.values()); print("RSUs", len(theta), "windows", n_all, "theta median %.3f min %.3f max %.3f" % (vals[len(vals) // 2], vals[0], vals[-1]))
if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--run", action="store_true"); ap.add_argument("--analyse", action="store_true"); a = ap.parse_args()
    if a.run: run()
    if a.analyse or a.run: analyse()
