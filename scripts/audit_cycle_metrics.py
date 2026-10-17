#!/usr/bin/env python3
"""audit_cycle_metrics.py -- per-cycle metrics file for one run (audit 2026-10-16).

For every routing cycle: the INSTANTANEOUS value of each reported metric and its RUNNING AVERAGE from the end of warm-up to that cycle,
so a 95 % CI can be computed from the instantaneous column. Sources:
  events_<run>.csv   M1, DR, FPR (event scorer, per-cycle TP/FP/FN/TN; running = pooled counts, the headline definition)
  series_<run>.csv   M6 / latency (per-cycle values: the *_inst columns when present, else the running sum of the logged first
                     differences -- exact, verified 178/178 against cur_lat_ms), TVR, UCR, M7, M10, M11, quarantined nodes
  MOBIGUARD_<run>    PDR (cur_PDR)
Ratios use pooled numerators/denominators for the running value; CIs use the per-cycle instantaneous values after warm-up.
usage: audit_cycle_metrics.py RESULTS_DIR TAG [--out-dir D] [--hf-label per_action]"""
import argparse, csv, glob, itertools, math, os, statistics as st, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import event_scorer as es

def rows_nohash(p): return list(csv.DictReader(l for l in open(p) if not l.startswith("#")))
def f(x):
    try: return float(x)
    except (TypeError, ValueError): return float("nan")
def ratio(a, b): return a / b if b else float("nan")

def build(res, tag, hf_label="per_action", warm=int(es.WARMUP_S), n_veh=None):
    ev_p = glob.glob(f"{res}/events_*_{tag}.csv")[0]; ev = es.parse(ev_p)
    n_veh = n_veh or int(ev.get("cfg", {}).get("n_veh", 200))
    per, summ = es.score(ev, n_veh, 64, 181, es.WARMUP_S, False, None, hf_label)
    ser = {}; sp = glob.glob(f"{res}/series_*_{tag}.csv")
    if sp:
        s = rows_nohash(sp[0])
        if s and "lat_delivered_inst" in s[0]:
            D = [f(r["lat_delivered_inst"]) for r in s]; L = [f(r["lat_sum_ms_inst"]) for r in s]; C = [f(r["m6_crypto_sum_ms_inst"]) for r in s]; off = 0
        else:   # older runs: logged columns are first differences of per-cycle values -> running sum recovers them (row k = cycle k-1)
            D = list(itertools.accumulate(f(r["lat_delivered"]) for r in s)); L = list(itertools.accumulate(f(r["lat_sum_ms"]) for r in s))
            C = list(itertools.accumulate(f(r["m6_crypto_sum_ms"]) for r in s)); off = 1
        for i, r in enumerate(s):
            c = int(f(r["cycle"])) - off
            ser[c] = dict(deliv=D[i], lat_sum=L[i], m6_sum=L[i] + C[i], tvr_v=f(r["tvr_violated"]), tvr_c=f(r["tvr_crit"]),
                          ucr_u=f(r["ucr_undetected_copies"]), ucr_a=f(r["ucr_all_copies"]), m7_bytes=f(r["m7_crypto_bytes"]), m7_pkts=f(r["m7_signed_pkts"]),
                          m10=f(r["m10_raw_ts"]), m11_att=f(r["m11_attempts"]), m11_blk=f(r["m11_blocked"]), quar=f(r["quarantined_nodes"]))
    pdr = {}; mp = glob.glob(f"{res}/MOBIGUARD_*_{tag}.csv")
    if mp:
        m = list(csv.reader(open(mp[0]))); h = [x.strip().lstrip("# ") for x in m[0]]
        for r in m[1:]:
            d = dict(zip(h, [v.strip() for v in r]))
            if "cycle" in d and "cur_PDR" in d: pdr[int(f(d["cycle"]))] = f(d["cur_PDR"])
    out, acc = [], dict(TP=0, FP=0, FN=0, TN=0, deliv=0, lat=0, m6=0, tv=0, tc=0, uu=0, ua=0, mb=0, mp=0, m11a=0, m11b=0)
    for p in per:
        c = p["c"]; z = ser.get(c, {}); post = c >= warm
        r = dict(cycle=c, post_warmup=int(post), TP=p["TP"], FP=p["FP"], FN=p["FN"], TN=p["TN"],
                 M1_inst=es.mcc(p["TP"], p["FP"], p["FN"], p["TN"]), DR_inst=ratio(p["TP"], p["TP"] + p["FN"]), FPR_inst=ratio(p["FP"], p["FP"] + p["TN"]),
                 PDR_inst=pdr.get(c, float("nan")),
                 lat_ms_inst=ratio(z.get("lat_sum", 0), z.get("deliv", 0)), M6_ms_inst=ratio(z.get("m6_sum", 0), z.get("deliv", 0)), delivered=z.get("deliv", float("nan")),
                 TVR_inst=ratio(z.get("tvr_v", 0), z.get("tvr_c", 0)), UCR_inst=ratio(z.get("ucr_u", 0), z.get("ucr_a", 0)),
                 M7_bytes_per_pkt_inst=ratio(z.get("m7_bytes", 0), z.get("m7_pkts", 0)), M10_raw_ts_inst=z.get("m10", float("nan")),
                 M11_UFCR_inst=ratio(z.get("m11_blk", 0), z.get("m11_att", 0)), quarantined_nodes=z.get("quar", float("nan")))
        # Supervisor 2026-10-18: M11 is counted from the attack start (the attacks are now contained before the warm-up ends); no poisoned FlowMod
        # exists before the attack, so accumulating every cycle is the same as starting at the attack.
        for k, v in (("m11a", z.get("m11_att", 0)), ("m11b", z.get("m11_blk", 0))): acc[k] += v if v == v else 0
        if post:
            for k, v in (("TP", p["TP"]), ("FP", p["FP"]), ("FN", p["FN"]), ("TN", p["TN"]), ("deliv", z.get("deliv", 0)), ("lat", z.get("lat_sum", 0)),
                         ("m6", z.get("m6_sum", 0)), ("tv", z.get("tvr_v", 0)), ("tc", z.get("tvr_c", 0)), ("uu", z.get("ucr_u", 0)), ("ua", z.get("ucr_a", 0)),
                         ("mb", z.get("m7_bytes", 0)), ("mp", z.get("m7_pkts", 0))):
                acc[k] += v if v == v else 0
            r.update(M1_run=es.mcc(acc["TP"], acc["FP"], acc["FN"], acc["TN"]), DR_run=ratio(acc["TP"], acc["TP"] + acc["FN"]), FPR_run=ratio(acc["FP"], acc["FP"] + acc["TN"]),
                     lat_ms_run=ratio(acc["lat"], acc["deliv"]), M6_ms_run=ratio(acc["m6"], acc["deliv"]), TVR_run=ratio(acc["tv"], acc["tc"]), UCR_run=ratio(acc["uu"], acc["ua"]),
                     M7_bytes_per_pkt_run=ratio(acc["mb"], acc["mp"]), M11_UFCR_run=ratio(acc["m11b"], acc["m11a"]))
            pv = [o["PDR_inst"] for o in out if o["post_warmup"] and o["PDR_inst"] == o["PDR_inst"]] + ([r["PDR_inst"]] if r["PDR_inst"] == r["PDR_inst"] else [])
            r["PDR_run"] = st.mean(pv) if pv else float("nan")
        out.append(r)
    def ci(k):
        v = [o[k] for o in out if o["post_warmup"] and o[k] == o[k]]
        return (st.mean(v), 1.96 * st.stdev(v) / math.sqrt(len(v)), len(v)) if len(v) > 1 else (float("nan"), float("nan"), len(v))
    summary = {k: ci(k) for k in ("M1_inst", "DR_inst", "FPR_inst", "PDR_inst", "lat_ms_inst", "M6_ms_inst", "TVR_inst", "UCR_inst", "M7_bytes_per_pkt_inst", "M11_UFCR_inst")}
    last = next((o for o in reversed(out) if o["post_warmup"]), {})
    summary.update(M1_pooled=last.get("M1_run"), DR_pooled=last.get("DR_run"), FPR_pooled=last.get("FPR_run"), M6_pooled_ms=last.get("M6_ms_run"), commit=ev.get("commit"), hf_label=hf_label)
    return out, summary

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("res"); ap.add_argument("tag"); ap.add_argument("--out-dir", default="."); ap.add_argument("--hf-label", default="per_action")
    a = ap.parse_args(); out, s = build(a.res, a.tag, a.hf_label)
    os.makedirs(a.out_dir, exist_ok=True); keys = list(dict.fromkeys(k for o in out for k in o))
    with open(f"{a.out_dir}/metrics_{a.tag}.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys); w.writeheader(); w.writerows(out)
    for k, v in s.items(): print(f"{k}: {v}")
