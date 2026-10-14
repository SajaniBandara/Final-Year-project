#!/usr/bin/env python3
"""phantom_report_tables.py -- PHANTOM tables and figures from the 2026-10-11 rerun (tags 9953b68, 39f3057, 49ada58, 37e3589), in docs/phantom_exp23/current_rerun/.
M1/DR/FPR from detection-only runs (event_scorer defaults; baselines on their own alarm bit), containment from closed-loop CSV rows.
Variants A1-A4 = S1-S4. Baselines: TAP on A1/A2, SFTO (rides in the A3/A4 full detection-only run)."""
import csv, glob, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
REPO = Path(__file__).resolve().parent.parent; OUT = REPO / "docs" / "phantom_exp23" / "current_rerun"; OUT.mkdir(exist_ok=True)
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
def score(tag, n=200, mask=None):
    f = glob.glob(str(RES / f"events_Attack*_{tag}.csv"))
    if not f: return None
    _, s = es.score(es.parse(f[0]), n, 64, 181, es.WARMUP_S, False, mask); return s
def last(tag):
    f = glob.glob(str(RES / f"MOBIGUARD_Attack*_{tag}.csv"))
    if not f: return {}
    r = list(csv.reader(open(f[0]))); h = [x.strip().lstrip("# ") for x in r[0]]; return {k: r[-1][i].strip() for i, k in enumerate(h)}
def f3(x): return "" if x is None or x != x else f"{x:.3f}"
def cell(s): return ("", "", "") if s is None else (f3(s["M1"]), f3(s["DR"]), f3(s["FPR"]))
def row_for(cfg_of, a, n=200):
    base = cfg_of(a)
    full = score(f"ph_{base}_full_do", n, None)
    if a in (1, 2): b = score(f"ph_{base}_full_do", n, 1 << 14); bn = "TAP"
    else: b = score(f"ph_{base}_full_do", n, 1 << 15); bn = "SFTO"
    lt = score(f"ph_{base}_light_do", n, None)
    r = dict(variant=f"S{a}")
    r["full_M1"], r["full_DR"], r["full_FPR"] = cell(full); r["baseline"] = bn; r["base_M1"], r["base_DR"], r["base_FPR"] = cell(b); r["light_M1"], r["light_DR"], r["light_FPR"] = cell(lt)
    return r
DP_VARIANTS = ("S2", "S4")   # data-plane variants: no FlowMod is issued, so UFCR does not apply (supervisor 2026-10-12, item d)
def finalize(r):
    # P2 (supervisor 2026-10-12): the OBU stage computes only S1 and S2-partial, so AB1 is defined on S1 and S2 only
    if str(r.get("arm", "")).startswith("AB1"):
        for c in ("S3_M1", "S4_M1"):
            if c in r: r[c] = "n/a (AB1 acts on S1, S2 only)"
    """UFCR n/a for the data-plane variants; at p = 100 there are no benign nodes, so only DR is shown (M1 and FPR undefined)."""
    if r.get("variant") in DP_VARIANTS and "UFCR" in r: r["UFCR"] = "n/a"
    if str(r.get("p", "")) == "100":
        for k in list(r):
            if k.endswith("_M1") or k.endswith("_FPR"): r[k] = "n/a (p=100: DR only)"
    return r
def write(name, rows):
    rows = [finalize(r) for r in rows]
    keys = []
    for r in rows:
        for k in r:
            if k not in keys: keys.append(k)
    with open(OUT / name, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(rows)
    print(name, len(rows), "rows")
rows = []
for p in (20, 40, 60, 80, 100):
    for a in (1, 2):
        for d in (25, 55, 100, 200): r = row_for(lambda a, p=p, d=d: f"e1_A{a}_p{p}_d{d}", a); r.update(p=p, delay_ms=d); rows.append(r)
    for a in (3, 4): r = row_for(lambda a, p=p: f"e1_A{a}_p{p}", a); r.update(p=p, delay_ms=""); rows.append(r)
write("phantom_exp1.csv", rows)
rows = []
for s in (10, 40, 70, 100, 130, 150):
    for a in (1, 2, 3, 4): r = row_for(lambda a, s=s: f"e2_v{s}_A{a}", a); r.update(speed_kmh=s); rows.append(r)
write("phantom_exp2.csv", rows)
rows = []
for n in (100, 160, 220, 280, 340, 400):
    for a in (1, 2, 3, 4): r = row_for(lambda a, n=n: f"e3_N{n}_A{a}", a, n); r.update(N=n); rows.append(r)
write("phantom_exp3.csv", rows)
rows = []
for ra in ("0p1", "0p28", "0p46", "0p64", "0p82", "1p0"):
    for a in (1, 2): r = row_for(lambda a, ra=ra: f"e4_r{ra}_A{a}", a); r.update(aoei=ra.replace("p", ".")); rows.append(r)
write("phantom_exp4.csv", rows)
rows = []
for a in (1, 2, 3, 4):
    r = row_for(lambda a: f"e5_A{a}", a); cl = last(f"ph_e5_A{a}_full_cl")
    r.update(M2_TVR=cl.get("avg_TVR", ""), contained_quarantine=cl.get("lmit_contained_quarantine_n", ""), contained_revocation=cl.get("lmit_contained_revocation_n", ""),
             lat_quarantine_ms=cl.get("lmit_lat_quarantine_ms", ""), M6_total_ms=cl.get("m6_total_ms", ""), UFCR=cl.get("UFCR", "")); rows.append(r)
write("phantom_exp5.csv", rows)
rows = []
arms = [("ab1", "AB1 no OBU stage"), ("ab7", "AB7 quarantine off"), ("ab8", "AB8 single-RSU commit"), ("ab9", "AB9 no isolation"), ("ab10", "AB10 forged keys"), ("ab12", "AB12 legitimise")]
cfg1 = lambda a, p: f"A{a}_p{p}_d100" if a in (1, 2) else f"A{a}_p{p}"
for p in (20, 40, 60, 80, 100):
    for k, lab in [("full", "full")] + arms:
        r = dict(arm=lab, p=p)
        for a in (1, 2, 3, 4):
            s = score(f"ph_e1_{cfg1(a, p)}_full_do") if k == "full" else score(f"ph_{k}_A{a}_p{p}_do")
            r[f"S{a}_M1"] = f3(s["M1"]) if s else ""
        cls = [last(f"ph_e1_{cfg1(a, p)}_full_cl") if k == "full" else last(f"ph_{k}_A{a}_p{p}_cl") for a in (1, 2, 3, 4)]
        if any(cls):
            r["contained_quarantine"] = sum(int(c.get("lmit_contained_quarantine_n", 0) or 0) for c in cls if c); r["contained_revocation"] = sum(int(c.get("lmit_contained_revocation_n", 0) or 0) for c in cls if c)
            u = [float(c["UFCR"]) for c in cls if c and c.get("UFCR") not in (None, "", "nan")]; r["UFCR_pct"] = f3(sum(u) / len(u)) if u else ""
            fo = [int(c.get("ctrl_failover_events", 0) or 0) for c in cls if c]; r["failover_events"] = sum(fo)
        rows.append(r)
write("phantom_ablations.csv", rows)
rows = []
for sp in (10, 40, 60, 70, 100, 130, 140, 150):
    for d in (18, 21, 25):
        a = score(f"ph_ab13_v{sp}_d{d}_adaptive_do"); b = score(f"ph_ab13_v{sp}_d{d}_static_do")
        rows.append(dict(speed_kmh=sp, delay_ms=d, adaptive_M1=f3(a["M1"]) if a else "", adaptive_DR=f3(a["DR"]) if a else "", static_M1=f3(b["M1"]) if b else "", static_DR=f3(b["DR"]) if b else ""))
write("phantom_ab13.csv", rows)
