#!/usr/bin/env python3
"""smoke_report_build2.py: before / after / pass-fail per Build 2 item (supervisor 2026-10-16). Output docs/SMOKE_BUILD2_2026-10-16.md."""
import csv, glob, json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
R = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
def ev(tag):
    f = glob.glob(str(R / f"events_Attack*_{tag}.csv")); return es.parse(f[0]) if f else None
def sc(tag, n=200, mask=None):
    e = ev(tag); return es.score(e, n, 64, 181, es.WARMUP_S, False, mask, "per_action")[1] if e else None
def rate(tag, bit, n=200):
    e = ev(tag)
    if not e: return None
    cells = {(c, nn) for nn in range(n, n + 64) for (c, w, m) in e["alm"].get(nn, []) if c >= 45 and (m >> bit) & 1}
    return len(cells) / (64 * (181 - 45))
def breach(tag, a, warm=45):
    f = glob.glob(str(R / f"series_Attack*_{tag}.csv"))
    if not f: return None
    L = open(f[0]).read().split("\n"); hdr = [h.strip() for h in [l for l in L if l.startswith("cycle")][0].split(",")]; ix = {h: i for i, h in enumerate(hdr)}
    num = den = 0.0
    for l in L:
        if l[:1].isdigit():
            p = l.split(",")
            if int(p[0]) < warm: continue
            if a <= 4: num += float(p[ix["tvr_violated"]]); den += float(p[ix["tvr_crit"]])
            else: num += float(p[ix["ucr_duplicates"]]); den += float(p[ix["allseen_pkts"]])
    return (num / den if den else None), den
def fv(x, d=3): return "n/a" if x is None or x != x else f"{x:.{d}f}"
out = []; P = out.append
P("## Build 2 smoke (seeds 2 and 3, 181 s)"); P("")
P("### C1 S1 baseline (increasing with speed, NNLS) and AB13: adaptive against static at 10 / 60 / 140 km/h, p40")
cut = json.load(open(Path(__file__).resolve().parent.parent / "docs/calibration/s1_static_cutoff.json"))
P(f"- static cutoff re-calibrated at 60 km/h under the new baseline: {cut['cutoff_ms']:.2f} ms")
for a in (1, 2):
    for sp in (10, 60, 140):
        for s in (2, 3):
            x = sc(f"ph_b2_A{a}_v{sp}_adaptive_s{s}_do"); y = sc(f"ph_b2_A{a}_v{sp}_static_s{s}_do")
            if x and y: P(f"- S{a} {sp} km/h seed {s}: adaptive M1 {fv(x['M1'])} DR {fv(x['DR'])} FPR {fv(x['FPR'],4)} | static M1 {fv(y['M1'])} DR {fv(y['DR'])} FPR {fv(y['FPR'],4)} -> {'adaptive above' if x['M1'] > y['M1'] + 1e-9 else ('TIE' if abs(x['M1'] - y['M1']) < 0.005 else 'STATIC ABOVE')}")
P(""); P("### C2 S4 relative rule: benign S4 false-alarm rate per node-cycle at every N (limit 1 %)")
for n in (100, 160, 220, 280, 340, 400):
    r = [rate(f"ph_b2_N{n}_benign_s{s}_full_do", 3, n) for s in (2, 3)]
    if None not in r: P(f"- N = {n}: seed 2 {100*r[0]:.2f} %, seed 3 {100*r[1]:.2f} % -> {'PASS' if max(r) <= 0.01 else 'FAIL'}")
P(""); P("### C3 A3 / A4 p40 against the attack rate: full against SFTO (M1, DR, FPR)")
for a in (3, 4):
    for rate_ in ("3p2", "10", "20"):
        for s in (2, 3):
            t = f"ph_b2_A{a}_r{rate_}_s{s}_full_do"; f = sc(t); b = sc(t, 200, 1 << 15)
            if f and b: P(f"- S{a} {rate_.replace('p', '.')} pkt/s seed {s}: full M1 {fv(f['M1'])} DR {fv(f['DR'])} FPR {fv(f['FPR'],4)} | SFTO M1 {fv(b['M1'])} DR {fv(b['DR'])} FPR {fv(b['FPR'],4)} -> {'full above' if f['M1'] > b['M1'] + 1e-9 else 'SFTO at or above'}")
P(""); P("### C4 Hydra: breach rate, compromise only vs both, control plane variants p40")
for a in (1, 3):
    for s in (2, 3):
        c = breach(f"hy_b2_compromise_A{a}_p40_s{s}", a); b = breach(f"hy_b2_both_A{a}_p40_s{s}", a)
        if c and b and c[0] is not None and b[0] is not None: P(f"- A{a} seed {s}: compromise only {c[0]:.4f} (n={c[1]:.0f}) | both {b[0]:.4f} (n={b[1]:.0f}) -> {'PASS (both >= compromise)' if b[0] >= c[0] else 'FAIL'}")
txt = "\n".join(out); Path(__file__).resolve().parent.parent.joinpath("docs/SMOKE_BUILD2_2026-10-16.md").write_text(txt + "\n"); print(txt)
