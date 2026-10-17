#!/usr/bin/env python3
"""rerun_hydra.py -- the Hydra letter (all eight variants, one NS-3 run per variant, pooled), Manhattan, seed 1, 181 s, NO DEFENCE (supervisor 2026-10-08/10).
Four configurations: neither (low speed, no compromise), mobility only (high speed), compromise only (low speed, controller compromised), both.
Low = 10 km/h, high = 140 km/h Manhattan traces (time-scaled, mean moving speed = label). Data-plane variants (A2, A4, A6, A8) act at most once per
zone residence L/s; a compromised controller removes that limit (--hydra_dwell, --hydra_compromise). Control-plane variants race no window.
Detection-only runs (no mitigation exists), every defence off; the reported quantity is the breach rate from the series file.
p in {20..100} per variant plus one benign anchor per configuration.   usage: rerun_hydra.py [--count] [--smoke] [--run] [--commit TAG] [--workers N]"""
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl
CONFIGS = {"neither": (10, 0), "mobility": (140, 0), "compromise": (10, 1), "both": (140, 1)}
P5 = [20, 40, 60, 80, 100]
def J(cfg, a, p):
    sp, comp = CONFIGS[cfg]
    tag = f"hy_{cfg}_A{a}_p{p}" if a else f"hy_{cfg}_benign"
    extra = ["--hydra_dwell=1", f"--hydra_compromise={comp}", f"--hydra_speed_kmh={sp}", "--enable_quarantine=0", "--attack_start_time=46"] + (["--ab_compromise_model=1"] if comp else [])   # audit: attack after the 45 s warm-up
    return dict(tag=tag, paper="Hydra", exp="hy", cfg=f"{cfg}_A{a}_p{p}", arm="nodef", mode="do", attack=a, pct=p, speed=sp,
                trace=f"mobility_manhattan_v{sp}.tcl", extra=extra, hydra_cfg=cfg)
def jobs():
    L = []
    for cfg in CONFIGS:
        L.append(J(cfg, 0, 0))
        # Supervisor audit 2026-10-17: control-plane variants are swept over K compromised controllers -- the SAME K in all four configs, with the
        # compromise model on so the K controllers exist -- and data-plane variants over p <= 30 %.
        for a in (1, 3, 5, 7):
            for K in (1, 2, 3, 4):
                j = J(cfg, a, 40); j["tag"] = f"hy_{cfg}_A{a}_K{K}"; j["cfg"] = f"{cfg}_A{a}_K{K}"; j["K"] = K
                j["extra"] = j["extra"] + [f"--n_compromised_controllers={K}"] + ([] if "--ab_compromise_model=1" in j["extra"] else ["--ab_compromise_model=1"])
                L.append(j)
        for a in (2, 4, 6, 8):
            for p in (5, 10, 20, 30): L.append(J(cfg, a, p))
    return L
def main():
    ap = argparse.ArgumentParser(description=__doc__); ap.add_argument("--count", action="store_true"); ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--run", action="store_true"); ap.add_argument("--commit", default=None); ap.add_argument("--workers", type=int, default=12)
    a = ap.parse_args(); L = jobs(); assert len({j["tag"] for j in L}) == len(L)
    rl.save_manifest(L, Path(__file__).resolve().parent.parent / "docs" / "hydra" / "hydra_manifest.json")
    if a.count: print("Hydra jobs:", len(L)); return
    if a.smoke: rl.run_jobs([j for j in L if j["tag"] == "hy_both_A8_p40"], a.commit, workers=1); return
    if a.run: rl.run_jobs(L, a.commit, workers=a.workers)
if __name__ == "__main__": main()
