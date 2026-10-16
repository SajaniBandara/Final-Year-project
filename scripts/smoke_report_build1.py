#!/usr/bin/env python3
"""smoke_report_build1.py: before / after / pass-fail per Build 1 item (supervisor 2026-10-16). Output docs/SMOKE_BUILD1_2026-10-16.md."""
import csv, glob, json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import all_metrics as am, event_scorer as es
R = am.RES
_c = {}
def m(tag, n=200):
    if tag not in _c:
        if not glob.glob(str(R / f"events_Attack*_{tag}.csv")): _c[tag] = None
        else: _c[tag] = am.one(dict(tag=tag, N=n, paper="smoke", exp="sm1", cfg="", arm="", mode="", attack=0, pct=0))
    return _c[tag]
def fv(x, d=3):
    try: v = float(x); return "n/a" if v != v else f"{v:.{d}f}"
    except (TypeError, ValueError): return "n/a"
def fpsrc(tag, n=200):
    f = glob.glob(str(R / f"events_Attack*_{tag}.csv"))
    if not f: return {}
    return es.score(es.parse(f[0]), n, 64, 181, es.WARMUP_S, False, None, "per_action")[1]["fp_by_src"]
out = []; P = out.append
P("## Build 1 smoke (seeds 2 and 3, 181 s, build 8a8898e after five passes, LSTM off until the retrain)"); P("")
P("### B1 / B2 detection only, A5-A8 p40: before (legacy inputs) -> after (no oracle, witness first failing hop, k = 2)")
P("| variant | seed | M1 before | M1 after | DR before | DR after | FPR before | FPR after | FPR <= 5 % | FP sources after |"); P("|---|---|---|---|---|---|---|---|---|---|")
for a in (5, 6, 7, 8):
    for s in (2, 3):
        b = m(f"vg_sm1_A{a}_p40_s{s}_before_do"); x = m(f"vg_sm1_A{a}_p40_s{s}_off_do")
        if not (b and x): continue
        P(f"| S{a} | {s} | {fv(b['M1_pooled'])} | {fv(x['M1_pooled'])} | {fv(b['DR_pooled'])} | {fv(x['DR_pooled'])} | {fv(b['FPR_pooled'],4)} | {fv(x['FPR_pooled'],4)} | {'PASS' if float(x['FPR_pooled']) <= 0.05 else 'FAIL'} | {fpsrc(f'vg_sm1_A{a}_p40_s{s}_off_do')} |")
P("")
P("### TP + FN unchanged by the fixes (same attack, before and after)")
for a in (5, 6, 7, 8):
    for s in (2, 3):
        fb = glob.glob(str(R / f"events_Attack*_vg_sm1_A{a}_p40_s{s}_before_do.csv")); fa = glob.glob(str(R / f"events_Attack*_vg_sm1_A{a}_p40_s{s}_off_do.csv"))
        if fb and fa:
            sb = es.score(es.parse(fb[0]), 200, 64, 181, es.WARMUP_S)[1]["TPFN"]; sa = es.score(es.parse(fa[0]), 200, 64, 181, es.WARMUP_S)[1]["TPFN"]
            P(f"- S{a} seed {s}: TP+FN before {sb}, after {sa} -> {'PASS' if sb == sa else 'differs by ' + str(sa - sb)}")
P(""); P("### Closed loop A5-A8 p40: honest vehicles quarantined and containment, before -> after")
for a in (5, 6, 7, 8):
    for s in (2, 3):
        b = m(f"vg_sm1_A{a}_p40_s{s}_before_cl"); x = m(f"vg_sm1_A{a}_p40_s{s}_off_cl")
        if b and x: P(f"- S{a} seed {s}: honest {b['honest_pct']:.1f} % -> {x['honest_pct']:.1f} % ({'PASS' if x['honest_pct'] <= 5 else 'FAIL'}); contained {b['contained_pct']:.0f} % -> {x['contained_pct']:.0f} %; M6 {fv(b['M6_ms_mean'],1)} -> {fv(x['M6_ms_mean'],1)} ms")
P("")
for s in (2, 3):
    x = m(f"vg_sm1_A5_p100_s{s}_off_cl")
    if x: P(f"- A5 p100 CL seed {s}: honest {x['honest_pct']:.1f} % ({'PASS' if x['honest_pct'] <= 5 else 'FAIL'}), contained {x['contained_pct']:.0f} %")
for a in (5, 6):
    for s in (2, 3):
        x = m(f"nx_sm1_A{a}_N100_s{s}_off_cl", 100)
        if x: P(f"- NEXUS A{a} N = 100 CL seed {s}: honest {x['honest_pct']:.1f} % ({'PASS' if x['honest_pct'] <= 5 else 'FAIL'}), contained {x['contained_pct']:.0f} %")
P(""); P("### With the old LSTM model (trained on the oracle features), detection only p40")
for a in (5, 6, 7, 8):
    for s in (2, 3):
        x = m(f"vg_sm1_A{a}_p40_s{s}_lstmold_do")
        if x: P(f"- S{a} seed {s}: M1 {fv(x['M1_pooled'])} DR {fv(x['DR_pooled'])} FPR {fv(x['FPR_pooled'],4)}")
P(""); P("### Decision item: penalties on one reporter (k = 1) against two (k = 2, as specified), closed loop")
for a in (5, 6, 7, 8):
    for s_ in (2, 3):
        k2 = m(f"vg_sm1_A{a}_p40_s{s_}_off_cl"); k1 = m(f"vg_sm1_A{a}_p40_s{s_}_k1_cl")
        if k1 and k2: P(f"- S{a} seed {s_}: k=2 honest {k2['honest_pct']:.1f} % contained {k2['contained_pct']:.0f} % | k=1 honest {k1['honest_pct']:.1f} % contained {k1['contained_pct']:.0f} %")
for s_ in (2, 3):
    k1 = m(f"vg_sm1_A5_p100_s{s_}_k1_cl")
    if k1: P(f"- S5 p100 seed {s_}: k=1 honest {k1['honest_pct']:.1f} % contained {k1['contained_pct']:.0f} %")
P(""); P("### B3 AB1 against Full on HF (latency M6, M1, M3, M4), detection only and closed loop")
for a in (5, 6, 7, 8):
    for s in (2, 3):
        f = m(f"vg_sm1_A{a}_p40_s{s}_off_do"); b = m(f"vg_sm1_A{a}_p40_s{s}_ab1_do"); fc = m(f"vg_sm1_A{a}_p40_s{s}_off_cl"); bc = m(f"vg_sm1_A{a}_p40_s{s}_ab1_cl")
        if f and b and fc and bc:
            P(f"- S{a} seed {s}: M1 full {fv(f['M1_pooled'])} vs AB1 {fv(b['M1_pooled'])} ({'AB1 ABOVE' if float(b['M1_pooled']) > float(f['M1_pooled']) + 1e-9 else 'AB1 not above'}); M6 DO {fv(f['M6_ms_mean'],2)} vs {fv(b['M6_ms_mean'],2)} ms; CL M3 {fv(fc['M3_UCR_mean'])} vs {fv(bc['M3_UCR_mean'])}, M4 {fv(fc['M4_lat_quarantine_ms'],0)} vs {fv(bc['M4_lat_quarantine_ms'],0)}")
P(""); P("### B2 AB6 against Full, A7 and A8 (M1)")
for a in (7, 8):
    for s in (2, 3):
        f = m(f"vg_sm1_A{a}_p40_s{s}_off_do"); b = m(f"vg_sm1_A{a}_p40_s{s}_ab6_do")
        if f and b: P(f"- S{a} seed {s}: Full {fv(f['M1_pooled'])} vs AB6 {fv(b['M1_pooled'])} -> {'PASS (AB6 below)' if float(b['M1_pooled']) < float(f['M1_pooled']) else 'FAIL (AB6 not below)'}")
P(""); P("### B4 M7 per arm and B5 M11 (closed loop, A1 / A3 p40)")
for a in (1, 3):
    for s in (2, 3):
        row = []
        for arm in ("full", "ab4", "ab8", "ab12"):
            x = m(f"ph_sm1_A{a}_p40_s{s}_{arm}_cl")
            if x:
                c = am.last_row(f"ph_sm1_A{a}_p40_s{s}_{arm}_cl")
                row.append(f"{arm}: M7 {fv(x['M7_bytes_per_pkt_mean'],0)} B, M10 ts {x['M10_raw_ts_exposed']}, FlowMods issued {c.get('ufcr_unauth_total','?')} / blocked {c.get('ufcr_blocked','?')} / legitimised {c.get('ufcr_legitimized','?')}")
        if row: P(f"- A{a} seed {s}: " + " | ".join(row))
P("")
for p in (20, 60, 100):
    x = m(f"ph_sm1_A1_p{p}_s2_full_cl")
    if x:
        c = am.last_row(f"ph_sm1_A1_p{p}_s2_full_cl"); P(f"- M11 scaling A1 p{p} seed 2: poisoned FlowMods issued {c.get('ufcr_unauth_total','?')}, blocked {c.get('ufcr_blocked','?')}, UFCR {x['UFCR_pct']} %")
txt = "\n".join(out); Path(__file__).resolve().parent.parent.joinpath("docs/SMOKE_BUILD1_2026-10-16.md").write_text(txt + "\n"); print(txt)
