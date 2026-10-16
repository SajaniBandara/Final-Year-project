#!/usr/bin/env python3
"""all_metrics.py -- one per-cycle metrics CSV per run and one summary row per run with EVERY reported metric (supervisor 2026-10-16, A2, A3, A6).
Per run: results_routing/cycle_metrics/metrics_<tag>.csv (instantaneous value and running average of M1, DR, FPR, M2 TVR, M3 UCR, M6, M7, M10, M11, PDR; audit_cycle_metrics.py)
and a row in docs/all_metrics_<paper>.csv with the post-warm-up mean +- 95 % CI of each instantaneous metric (never the last row of the series: its latency and M6 columns are
first differences), pooled M1 / DR / FPR, time to detection, containment, honest quarantines and the closed-loop scalars M4, M5.
usage: all_metrics.py [paper ...] (phantom vanguard nexus hydra; default all)"""
import csv, glob, json, math, os, sys
from multiprocessing import Pool
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_cycle_metrics as acm, event_scorer as es
REPO = Path(__file__).resolve().parent.parent
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
OUTD = RES / "cycle_metrics"; OUTD.mkdir(exist_ok=True)
MAN = {"phantom": REPO / "docs/phantom_exp23/rerun/phantom_manifest.json", "vanguard": REPO / "docs/vanguard_hf/vanguard_manifest.json",
       "nexus": REPO / "docs/nexus/nexus_manifest.json", "hydra": REPO / "docs/hydra/hydra_manifest.json"}
def f(x):
    try: return float(x)
    except (TypeError, ValueError): return float("nan")
def last_row(tag):
    p = glob.glob(str(RES / f"MOBIGUARD_Attack*_{tag}.csv"))
    if not p: return {}
    r = list(csv.reader(open(p[0]))); h = [x.strip().lstrip("# ") for x in r[0]]; return dict(zip(h, [v.strip() for v in r[-1]]))
def one(job):
    tag, n_veh = job["tag"], job.get("N", 200)
    try:
        out, s = acm.build(str(RES), tag, "per_action", n_veh=n_veh)
    except Exception as e:
        return dict(tag=tag, error=str(e)[:80])
    keys = list(dict.fromkeys(k for o in out for k in o))
    with open(OUTD / f"metrics_{tag}.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys); w.writeheader(); w.writerows(out)
    ev = es.parse(glob.glob(str(RES / f"events_Attack*_{tag}.csv"))[0])
    row = dict(tag=tag, paper=job.get("paper"), exp=job.get("exp"), cfg=job.get("cfg"), arm=job.get("arm"), mode=job.get("mode"), attack=job.get("attack"), pct=job.get("pct"), N=n_veh)
    names = {"M1_inst": "M1", "DR_inst": "DR", "FPR_inst": "FPR", "PDR_inst": "PDR", "lat_ms_inst": "latency_ms", "M6_ms_inst": "M6_ms", "TVR_inst": "M2_TVR", "UCR_inst": "M3_UCR",
             "M7_bytes_per_pkt_inst": "M7_bytes_per_pkt", "M11_UFCR_inst": "M11_UFCR"}
    for k, v in s.items():
        if isinstance(v, tuple): row[names[k] + "_mean"] = v[0]; row[names[k] + "_ci95"] = v[1]
    row.update(M1_pooled=s.get("M1_pooled"), DR_pooled=s.get("DR_pooled"), FPR_pooled=s.get("FPR_pooled"), commit=s.get("commit"))
    # time to detection and containment / honest quarantines from the event log
    t = es.time_to_detection(ev, n_veh, 64)
    row.update(TTD_median_cycles=t["median"], TTD_mean_cycles=t["mean"], attackers=t["n_attackers"], undetected_attackers=t["undetected"])
    vatk = {x for x in ev["atk"] if x < n_veh}; atk = {x for (c, x) in ev["act"] if n_veh <= x < n_veh + 64} | {x for x in ev["atk"] if x >= n_veh}
    qh = sum(1 for x in ev["qua"] if x < n_veh and x not in vatk); qt = sum(1 for x in ev["qua"] if x in atk or x in vatk); na = len(atk) + len(vatk)
    row.update(contained=qt, attackers_all=na, contained_pct=(100.0 * qt / na if na else float("nan")), honest_vehicles_quarantined=qh, honest_pct=100.0 * qh / n_veh)
    c = last_row(tag)    # closed-loop / cumulative scalars (final values, not differences)
    for src, dst in (("lmit_lat_quarantine_ms", "M4_lat_quarantine_ms"), ("lmit_lat_revocation_ms", "M4_lat_revocation_ms"), ("ctrl_failover_events", "failover_events"),
                     ("ctrl_failover_max_ms", "M5_failover_max_ms"), ("m10_raw_ts_exposed", "M10_raw_ts_exposed"), ("m10_next_hop_exposed", "M10_next_hop_exposed"),
                     ("WAP_precision", "M12_WAP_precision"), ("WAP_recall", "M12_WAP_recall"), ("UFCR", "UFCR_pct")):
        row[dst] = c.get(src, "")
    return row
def main():
    papers = sys.argv[1:] or list(MAN)
    for paper in papers:
        jobs = [dict(j, paper=paper) for j in json.load(open(MAN[paper])) if glob.glob(str(RES / f"events_Attack*_{j['tag']}.csv"))]
        with Pool(10) as pool: rows = pool.map(one, jobs, chunksize=4)
        bad = [r for r in rows if "error" in r]; rows = [r for r in rows if "error" not in r]
        keys = list(dict.fromkeys(k for r in rows for k in r))
        with open(REPO / "docs" / f"all_metrics_{paper}.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=keys); w.writeheader(); w.writerows(rows)
        print(paper, len(rows), "runs;", len(bad), "errors", [b["tag"] for b in bad[:3]])
if __name__ == "__main__": main()
