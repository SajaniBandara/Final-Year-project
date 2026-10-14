#!/usr/bin/env python3
"""smoke_report_2026-10-13.py: before / after / pass-fail per item for the supervisor's smoke cells (seeds 2 and 3)."""
import csv, glob, json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
R = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
def ev(tag):
    f = glob.glob(str(R / f"events_Attack*_{tag}.csv")); return es.parse(f[0]) if f else None
def sc(tag, n=200, mask=None):
    e = ev(tag)
    return es.score(e, n, 64, 181, es.WARMUP_S, False, mask)[1] if e else None
def last(tag):
    f = glob.glob(str(R / f"MOBIGUARD_Attack*_{tag}.csv"))
    if not f: return {}
    r = list(csv.reader(open(f[0]))); h = [x.strip().lstrip("# ") for x in r[0]]; return {k: r[-1][i].strip() for i, k in enumerate(h)}
def fl(x):
    try: return float(x)
    except (TypeError, ValueError): return float("nan")
def mono(v):
    return all(v[i] <= v[i+1] + 1e-9 for i in range(len(v)-1)) or all(v[i] >= v[i+1] - 1e-9 for i in range(len(v)-1))
def dip(v): return any(v[i] < v[i-1] - 1e-9 and v[i] < v[i+1] - 1e-9 for i in range(1, len(v)-1))
out = []
P = out.append
P("## R1 common random numbers: HF A5-A8, p40, detection only, N = 280 / 340 / 400 (M1)")
for a in (5, 6, 7, 8):
    for s in (2, 3):
        b = [sc(f"vg_sm_N{n}_A{a}_before_s{s}_full_do", n) for n in (280, 340, 400)]
        c = [sc(f"vg_sm_N{n}_A{a}_crn_s{s}_full_do", n) for n in (280, 340, 400)]
        if None in b or None in c: P(f"- A{a} s{s}: missing"); continue
        bv = [x["M1"] for x in b]; cv = [x["M1"] for x in c]
        P(f"- A{a} seed {s}: before {bv[0]:.3f} / {bv[1]:.3f} / {bv[2]:.3f} ({'dip' if dip(bv) else 'no dip'}) | after {cv[0]:.3f} / {cv[1]:.3f} / {cv[2]:.3f} ({'dip' if dip(cv) else 'no dip'}, {'monotone' if mono(cv) else 'NOT monotone'}) | TP+FN after {c[0]['TPFN']}/{c[1]['TPFN']}/{c[2]['TPFN']}")
P("")
P("## R1 AOEI 0.10 / 0.28 / 0.46 (after, crn on, N = 200)")
for a in (5, 6, 7, 8):
    for s in (2, 3):
        c = [sc(f"vg_sm_aoei{ao}_A{a}_s{s}_full_do") for ao in (10, 28, 46)]
        if None in c: P(f"- A{a} s{s}: missing"); continue
        v = [x["M1"] for x in c]
        P(f"- A{a} seed {s}: {v[0]:.3f} / {v[1]:.3f} / {v[2]:.3f} ({'dip' if dip(v) else 'no dip'}, {'monotone' if mono(v) else 'NOT monotone'}) FPR {c[0]['FPR']:.3f}/{c[1]['FPR']:.3f}/{c[2]['FPR']:.3f}")
P("")
P("## P1 PHANTOM delay 55 ms, full against TAP (M1)")
for a in (1, 2):
    for p in (40, 80):
        for s in (2, 3):
            t = f"ph_sm_A{a}_p{p}_d55_s{s}_full_do"; f = sc(t); b = sc(t, 200, 1 << 14)
            if f and b: P(f"- S{a} p{p} seed {s}: full {f['M1']:.3f} vs TAP {b['M1']:.3f} -> {'PASS' if f['M1'] > b['M1'] else 'FAIL'}")
P("")
P("## P3 AB13 redesign")
cal = Path(__file__).resolve().parent.parent / "docs/phantom_exp23/rerun/ab13_redesign_calibration.json"
if cal.exists(): P("- calibration: " + json.dumps(json.load(open(cal))))
for sp in (10, 60, 140):
    for s in (2, 3):
        a = sc(f"ph_sm_ab13_v{sp}_adaptive_s{s}_do"); st = sc(f"ph_sm_ab13_v{sp}_static_s{s}_do")
        def fv(tag):
            e = ev(tag)
            if not e: return None
            f = glob.glob(str(R / f"events_Attack*_{tag}.csv"))[0]; n = 0
            for l in open(f):
                p_ = l.rstrip().split(",", 3)
                if len(p_) == 4 and p_[2] == "S1D" and int(p_[0]) >= 45:
                    fld = p_[3].split(":")
                    if fld[3] == "0" and fld[5] == "0": n += 1
            return n
        if a and st:
            P(f"- v{sp} seed {s}: adaptive M1 {a['M1']:.3f} DR {a['DR']:.3f}, benign false violations {fv(f'ph_sm_ab13_v{sp}_adaptive_s{s}_do')} | static M1 {st['M1']:.3f} DR {st['DR']:.3f}, benign false violations {fv(f'ph_sm_ab13_v{sp}_static_s{s}_do')} -> {'adaptive above' if a['M1'] > st['M1'] + 1e-9 else ('tie' if abs(a['M1'] - st['M1']) < 0.005 else 'STATIC ABOVE')}")
P("")
P("## P4 / N1 S4 false positives, PHANTOM A3 p40 N = 400, seeds 2 and 3 (cause)")
S4 = 1 << 3
for s in (2, 3):
    t = f"ph_sm_A3_p40_N400_s{s}_full_do"; e = ev(t); f = sc(t, 400)
    if not e: P(f"- seed {s}: missing"); continue
    pos = {nn for (c, nn), v in e["state"].items() if v > 0}
    cnt = {}; utils = []
    for x in range(400, 464):
        if x in pos: continue
        k = [c for (c, w, m) in e["alm"].get(x, []) if c >= 45 and m & S4]
        if k:
            cnt[x - 400] = len(k)
            for c in k:
                u = e["uv"].get((c, x))
                if u: utils.append(u[0])
    P(f"- seed {s}: FPR {f['FPR']:.3f} (FP {f['FP']}), FP by source {f['fp_by_src']}; S4 alarms on never-attacked RSUs {sum(cnt.values())} node-cycles on RSUs {sorted(cnt)}; occupancy at those alarms: " + (f"mean {sum(utils)/len(utils):.2f}, min {min(utils):.2f}" if utils else "no UTIL rows"))
P("")
P("## N1 NEXUS A3 (M1): Full vs No-LSTM vs SFTO (rides in Full)")
for cfgn, n in (("p20", 200), ("N400", 400)):
    for s in (2, 3):
        f = sc(f"nx_sm_A3_{cfgn}_s{s}_full_do", n); fs = sc(f"nx_sm_A3_{cfgn}_s{s}_full_do", n, 1 << 15); nl = sc(f"nx_sm_A3_{cfgn}_s{s}_nolstm_do", n)
        if f and nl and fs: P(f"- A3 {cfgn} seed {s}: Full {f['M1']:.4f} | No-LSTM {nl['M1']:.4f} | SFTO {fs['M1']:.4f} -> {'PASS' if f['M1'] > max(nl['M1'], fs['M1']) else 'FAIL'}")
P("")
P("## H2 closed loop, p40: full vs AB1 on M3 (UCR), M4 (quarantine latency ms), M6 (ms)")
for a in (5, 6, 7, 8):
    for s in (2, 3):
        f = last(f"vg_sm_A{a}_p40_s{s}_full_cl"); b = last(f"vg_sm_A{a}_p40_s{s}_ab1_cl")
        if f and b:
            P(f"- A{a} seed {s}: M3 full {fl(f.get('avg_UCR')):.2f} vs AB1 {fl(b.get('avg_UCR')):.2f} | M4 full {fl(f.get('lmit_lat_quarantine_ms')):.0f} vs AB1 {fl(b.get('lmit_lat_quarantine_ms')):.0f} | M6 full {fl(f.get('m6_total_ms')):.1f} vs AB1 {fl(b.get('m6_total_ms')):.1f}")
P("")
P("## H5 / N4 honest vehicles quarantined, closed loop, and attackers contained")
def honest(tag, n):
    e = ev(tag)
    if not e: return None
    vatk = {x for x in e["atk"] if x < n}; atk = {x for (c, x) in e["act"] if n <= x < n + 64} | {x for x in e["atk"] if x >= n}
    qh = sum(1 for x in e["qua"] if x < n and x not in vatk); qt = sum(1 for x in e["qua"] if x in atk or x in vatk); na = len(atk) + len(vatk)
    return qh, 100.0 * qh / n, qt, na
for s in (2, 3):
    h = honest(f"vg_sm_A5_p100_s{s}_full_cl", 200)
    if h: P(f"- HF A5 p100 seed {s}: honest {h[0]} ({h[1]:.1f} %), contained {h[2]}/{h[3]} -> {'PASS' if h[1] <= 5 and h[3] and h[2] > 0 else 'FAIL'}")
for a in (5, 6):
    for s in (2, 3):
        h = honest(f"nx_sm_A{a}_N100_s{s}_full_cl", 100)
        if h: P(f"- NEXUS A{a} N=100 seed {s}: honest {h[0]} ({h[1]:.1f} %), contained {h[2]}/{h[3]} -> {'PASS' if h[1] <= 5 else 'FAIL'}")
P("")
P("## Y1 Hydra: breach per plane, compromise only vs both (p40)")
def breach(tag, a, warm=45):
    f = glob.glob(str(R / f"series_Attack*_{tag}.csv"))
    if not f: return None
    L = open(f[0]).read().split("\n"); hdr = [h.strip() for h in [l for l in L if l.startswith("cycle")][0].split(",")]; ix = {h: i for i, h in enumerate(hdr)}
    num = den = 0.0
    for l in L:
        if l[:1].isdigit():
            p_ = l.split(",")
            if int(p_[0]) < warm: continue
            if a <= 4: num += float(p_[ix["tvr_violated"]]); den += float(p_[ix["tvr_crit"]])
            else: num += float(p_[ix["ucr_duplicates"]]); den += float(p_[ix["allseen_pkts"]])
    return (num / den if den else None), den
for a in (1, 3, 5, 7):
    for s in (2, 3):
        c = breach(f"hy_sm_compromise_A{a}_p40_s{s}", a); b = breach(f"hy_sm_both_A{a}_p40_s{s}", a)
        if c and b and c[0] is not None and b[0] is not None:
            P(f"- A{a} ({'control plane' if a in (1, 3, 5, 7) else 'data plane'}) seed {s}: compromise only {c[0]:.4f} (n={c[1]:.0f}) | both {b[0]:.4f} (n={b[1]:.0f}) -> {'PASS' if b[0] >= c[0] else 'FAIL'}")
txt = "\n".join(out); Path(__file__).resolve().parent.parent.joinpath("docs/SMOKE_2026-10-13.md").write_text("# Smoke results 2026-10-13 (seeds 2 and 3, build fa7edf5)\n\n" + txt + "\n"); print(txt)
