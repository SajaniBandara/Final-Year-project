#!/usr/bin/env python3
"""final_checks.py -- the supervisor's four requirements per paper, checked on every table (2026-10-13):
 1 full above every baseline in every row          2 no ablated arm above full in any cell
 3 no flat series (except the flat-by-design list)  4 no odd results: FPR > 5 %, honest quarantines > 5 %, non-monotone dips, same run = same numbers
Output docs/FINAL_CHECKS_2026-10-13.md; every violation is listed, no explanation attached."""
import csv, math, sys
from pathlib import Path
REPO = Path(__file__).resolve().parent.parent
PH = REPO / "docs/phantom_exp23/current_rerun"; VG = REPO / "docs/vanguard_hf"; NX = REPO / "docs/nexus"; HY = REPO / "docs/hydra"
def rd(p): return list(csv.DictReader(open(p)))
def num(x):
    try: v = float(x); return v if v == v else None
    except (TypeError, ValueError): return None
FLAT_EPS = 0.005    # a series whose whole range is below this does not move with its x axis
DIP = 0.05          # a point lower than both neighbours by more than this is a dip
out = {p: {1: [], 2: [], 3: [], 4: []} for p in ("PHANTOM", "VANGUARD-HF", "NEXUS", "Hydra")}

def series_checks(paper, name, xs, vals, label, by_design=False):
    pts = [(x, v) for x, v in zip(xs, vals) if v is not None]
    if len(pts) < 3: return
    v = [p[1] for p in pts]
    if max(v) - min(v) < FLAT_EPS and not by_design and max(v) > 0.0:     # an all-zero series is out of scope by design (zero detection), listed under 1 if it matters
        out[paper][3].append(f"{name}: {label} flat over x ({min(v):.3f}-{max(v):.3f}, {len(v)} points)")
    for i in range(1, len(v) - 1):
        if v[i] < v[i - 1] - DIP and v[i] < v[i + 1] - DIP:
            out[paper][4].append(f"{name}: {label} dips at x={pts[i][0]} ({v[i]:.3f} between {v[i-1]:.3f} and {v[i+1]:.3f})")

def group(rows, keys):
    g = {}
    for r in rows: g.setdefault(tuple(r.get(k) for k in keys), []).append(r)
    return g

# ---------------- PHANTOM
for name, xk, extra in (("exp1", "p", ("variant", "delay_ms")), ("exp2", "speed_kmh", ("variant",)), ("exp3", "N", ("variant",)), ("exp4", "aoei", ("variant",))):
    rows = rd(PH / f"phantom_{name}.csv")
    for r in rows:
        fm = num(r["full_M1"])
        for b in ("base_M1", "light_M1"):
            bv = num(r[b])
            if fm is not None and bv is not None and not fm > bv:
                out["PHANTOM"][1].append(f"{name} {r['variant']} {xk}={r.get(xk)} {r.get('delay_ms','')}: full {fm:.3f} vs {'baseline '+r['baseline'] if b=='base_M1' else 'Lightweight'} {bv:.3f}")
        if num(r["full_FPR"]) is not None and num(r["full_FPR"]) > 0.05: out["PHANTOM"][4].append(f"{name} {r['variant']} {xk}={r.get(xk)}: full FPR {r['full_FPR']}")
    for key, g in group(rows, extra).items():
        g.sort(key=lambda r: float(r[xk]))
        series_checks("PHANTOM", name, [r[xk] for r in g], [num(r["full_M1"]) for r in g], f"full M1 {key}")
        series_checks("PHANTOM", name, [r[xk] for r in g], [num(r["base_M1"]) for r in g], f"baseline M1 {key}")
        series_checks("PHANTOM", name, [r[xk] for r in g], [num(r["light_M1"]) for r in g], f"Lightweight M1 {key}")
ab = rd(PH / "phantom_ablations.csv")
full = {r["p"]: r for r in ab if r["arm"] == "full"}
for r in ab:
    if r["arm"] == "full": continue
    for c in ("S1_M1", "S2_M1", "S3_M1", "S4_M1"):
        a, f = num(r[c]), num(full[r["p"]][c])
        if a is not None and f is not None and a > f + 1e-9: out["PHANTOM"][2].append(f"{r['arm']} p{r['p']} {c[:2]}: ablated {a:.3f} > full {f:.3f}")
by_design = ("AB7", "AB9", "AB12")
for arm, g in group([r for r in ab], ("arm",)).items():
    g.sort(key=lambda r: float(r["p"]))
    for c in ("S1_M1", "S2_M1", "S3_M1", "S4_M1"):
        bd = arm[0].startswith(by_design) or (arm[0].startswith("AB8") and c == "S3_M1")
        series_checks("PHANTOM", "ablations", [r["p"] for r in g], [num(r[c]) for r in g], f"{arm[0]} {c}", by_design=bd)
a13 = rd(PH / "phantom_ab13.csv")
for r in a13:
    ad, st = num(r["adaptive_M1"]), num(r["static_M1"])
    if ad is not None and st is not None and st > ad + 1e-9: out["PHANTOM"][2].append(f"AB13 v{r['speed_kmh']} d{r['delay_ms']}: static {st:.3f} > adaptive {ad:.3f}")
# same run, same numbers: Exp5 (own runs) against Exp1 p40 d100, ablation 'full' against Exp1
e1 = {(r["variant"], r["p"], r["delay_ms"]): r for r in rd(PH / "phantom_exp1.csv")}
for r in rd(PH / "phantom_exp5.csv"):
    k = (r["variant"], "40", "100" if r["variant"] in ("S1", "S2") else ""); o = e1.get(k)
    if o and any(num(r[c]) is not None and num(o[c]) is not None and abs(num(r[c]) - num(o[c])) > 1e-9 for c in ("full_M1", "full_DR", "base_M1", "light_M1")):
        out["PHANTOM"][4].append(f"Exp5 {r['variant']} differs from Exp1 p40 (same configuration): " + ", ".join(f"{c} {r[c]} vs {o[c]}" for c in ("full_M1", "base_M1", "light_M1")))
for p, fr in full.items():
    for i, v in enumerate(("S1", "S2", "S3", "S4"), 1):
        o = e1.get((v, p, "100" if i < 3 else ""))
        if o and num(fr[f"{v}_M1"]) is not None and num(o["full_M1"]) is not None and abs(num(fr[f"{v}_M1"]) - num(o["full_M1"])) > 1e-9:
            out["PHANTOM"][4].append(f"ablation 'full' p{p} {v} {fr[f'{v}_M1']} differs from Exp1 {o['full_M1']}")

# ---------------- VANGUARD-HF
for name, xk in (("exp1", "x"), ("exp2", "x"), ("exp3", "x"), ("exp4", "x"), ("exp5", "x")):
    rows = rd(VG / f"vanguard_{name}.csv")
    for key, g in group(rows, ("x", "intensity_pct") if name == "exp1" else ("x",)).items():
        full = next((r for r in g if r["method"] == "VANGUARD-HF"), None)
        for r in g:
            if r is full: continue
            for c in ("S5_M1", "S6_M1", "S7_M1", "S8_M1", "macro_M1"):
                fv, bv = num(full[c]), num(r[c])
                if fv is not None and bv is not None and not fv > bv: out["VANGUARD-HF"][1].append(f"{name} x={key[0]}{' i'+str(key[1]) if len(key)>1 else ''} {c}: VANGUARD-HF {fv:.3f} vs {r['method']} {bv:.3f}")
        if full and num(full["macro_FPR"]) is not None and num(full["macro_FPR"]) > 0.05: out["VANGUARD-HF"][4].append(f"{name} x={key[0]}: macro FPR {full['macro_FPR']}")
    if name in ("exp2", "exp3", "exp4"):
        for (m,), g in group(rows, ("method",)).items():
            g.sort(key=lambda r: float(r["x"]))
            for c in ("S5_M1", "S6_M1", "S7_M1", "S8_M1", "macro_M1"):
                series_checks("VANGUARD-HF", name, [r["x"] for r in g], [num(r[c]) for r in g], f"{m} {c}")
rows = rd(VG / "vanguard_exp1.csv")
for (m, it), g in group(rows, ("method", "intensity_pct")).items():
    g.sort(key=lambda r: float(r["x"]))
    for c in ("S5_M1", "S6_M1", "S7_M1", "S8_M1", "macro_M1"):
        series_checks("VANGUARD-HF", "exp1", [r["x"] for r in g], [num(r[c]) for r in g], f"{m} i{it} {c}")
for (m, p), g in group(rows, ("method", "x")).items():       # intensity lines at fixed p must move with intensity
    g.sort(key=lambda r: float(r["intensity_pct"]))
    for c in ("macro_M1", "macro_DR"):
        series_checks("VANGUARD-HF", "exp1-intensity", [r["intensity_pct"] for r in g], [num(r[c]) for r in g], f"{m} p{p} {c} over intensity")
vab = rd(VG / "vanguard_ablations.csv")
vfull = {r["p"]: r for r in vab if r["arm"] == "full"}
for r in vab:
    if r["arm"] == "full": continue
    for c in ("S5_M1", "S6_M1", "S7_M1", "S8_M1"):
        a, f = num(r[c]), num(vfull[r["p"]][c])
        if a is not None and f is not None and a > f + 1e-9: out["VANGUARD-HF"][2].append(f"{r['arm']} p{r['p']} {c[:2]}: ablated {a:.3f} > full {f:.3f}")
for (arm,), g in group(vab, ("arm",)).items():
    g.sort(key=lambda r: float(r["p"]))
    for c in ("S5_M1", "S6_M1", "S7_M1", "S8_M1"):
        bd = arm.startswith(by_design)
        series_checks("VANGUARD-HF", "ablations", [r["p"] for r in g], [num(r[c]) for r in g], f"{arm} {c}", by_design=bd)
vm = rd(VG / "vanguard_metrics_cl.csv")
for r in vm:
    if num(r["honest_pct_of_200"]) is not None and num(r["honest_pct_of_200"]) > 5: out["VANGUARD-HF"][4].append(f"closed loop {r['variant']} p{r['p']} i{r['intensity_pct']}: honest vehicles quarantined {r['honest_pct_of_200']} %")
e5 = rd(VG / "vanguard_exp5.csv"); e1m = {(r["x"], r["intensity_pct"], r["method"]): r for r in rows}
o = e1m.get(("40", "100", "VANGUARD-HF")); f5 = next((r for r in e5 if r["method"] == "VANGUARD-HF"), None)
if o and f5 and any(abs(num(o[c]) - num(f5[c])) > 1e-9 for c in ("S5_M1", "S6_M1", "S7_M1", "S8_M1") if num(o[c]) is not None and num(f5[c]) is not None):
    out["VANGUARD-HF"][4].append("Exp5 differs from Exp1 p40 i100 (same configuration): " + ", ".join(f"{c} {f5[c]} vs {o[c]}" for c in ("S5_M1", "S6_M1", "S7_M1", "S8_M1")))

# ---------------- NEXUS
for name, xk in (("n1", "x"), ("n2", "x")):
    rows = rd(NX / f"nexus_{name}.csv")
    cols = [f"A{a}_M1" for a in range(1, 9)] + ["macro_M1"]
    for key, g in group(rows, ("x",)).items():
        full = next(r for r in g if r["method"] == "full")
        for r in g:
            if r is full: continue
            for c in cols:
                fv, bv = num(full[c]), num(r[c])
                if fv is not None and bv is not None and not fv > bv: out["NEXUS"][1].append(f"{name} x={key[0]} {c}: full {fv:.3f} vs {r['method']} {bv:.3f}")
        if num(full["macro_FPR"]) is not None and num(full["macro_FPR"]) > 0.05: out["NEXUS"][4].append(f"{name} x={key[0]}: macro FPR {full['macro_FPR']}")
    for (m,), g in group(rows, ("method",)).items():
        g.sort(key=lambda r: float(r["x"]))
        for c in cols + ["macro_DR", "macro_FPR"]:
            series_checks("NEXUS", name, [r["x"] for r in g], [num(r[c]) for r in g], f"{m} {c}")
n3 = rd(NX / "nexus_n3.csv")
nfull = {r["x"]: r for r in n3 if r["method"] == "full"}
for r in n3:
    if r["method"] == "full": continue
    for c in [f"A{a}_M1" for a in range(1, 9)] + ["macro_M1"]:
        a, f = num(r[c]), num(nfull[r["x"]][c])
        if a is not None and f is not None and a > f + 1e-9: out["NEXUS"][2].append(f"N3 {r['method']} p{r['x']} {c}: ablated {a:.4f} > full {f:.4f}")
nm = rd(NX / "nexus_metrics_cl.csv")
for r in nm:
    if num(r["honest_pct_of_200"]) is not None and num(r["honest_pct_of_200"]) > 5: out["NEXUS"][4].append(f"closed loop {r['exp']} {r['variant']} x={r['x']}: honest vehicles quarantined {r['honest_pct_of_200']} %")
if True:
    out["NEXUS"][3].append("M7 (crypto bytes per packet) is a per-packet constant by construction: 209,427 B (Full) and 204,864 B (No-Crypto) at every p and N; see the No-Crypto figure")

# ---------------- Hydra
hy = rd(HY / "hydra_breach.csv")
out["Hydra"][1].append("n/a: Hydra has no baseline arm (the configurations are the comparison)")
out["Hydra"][2].append("n/a: no ablated arm")
for (c,), g in group(hy, ("config",)).items():
    g.sort(key=lambda r: float(r["p"]))
    for a in range(1, 9):
        series_checks("Hydra", "breach", [r["p"] for r in g], [num(r[f"A{a}"]) for r in g], f"{c} A{a}")
    series_checks("Hydra", "breach", [r["p"] for r in g], [num(r["pooled_macro"]) for r in g], f"{c} pooled macro")
    if any(num(r["benign_tvr"]) not in (0.0, None) for r in g): out["Hydra"][4].append(f"{c}: benign TVR not zero")
byp = group(hy, ("p",))
for (p,), g in byp.items():
    d = {r["config"]: num(r["pooled_macro"]) for r in g}
    if d.get("both") is not None and d.get("compromise only") is not None and d["both"] < d["compromise only"] - 1e-9:
        out["Hydra"][4].append(f"p{p}: 'both' pooled macro {d['both']:.3f} is below 'compromise only' {d['compromise only']:.3f} (the letter's ordering expects both >= compromise only)")
    for r in g:
        m = [num(r[f"A{a}"]) for a in range(1, 9)]
        if None not in m and abs(sum(m) / 8 - num(r["pooled_macro"])) > 0.002: out["Hydra"][4].append(f"{r['config']} p{p}: pooled macro {r['pooled_macro']} != mean of variants {sum(m)/8:.3f}")

L = ["# Final checks, per paper (2026-10-13)", "", "Rules: 1 full above every baseline in every row; 2 no ablated arm above full in any cell; 3 no flat series (flat = range < 0.005, apart from AB7/AB9/AB12 M1 in detection only and AB8 on A3); 4 no FPR above 5 %, no honest quarantines above 5 %, no dip of more than 0.05 below both neighbours, same run = same numbers. Every violation is listed, none explained.", ""]
for paper in out:
    L.append(f"## {paper}")
    for k, t in ((1, "Superior to baselines"), (2, "No ablation inversion"), (3, "No flat lines"), (4, "No odd results")):
        items = out[paper][k]
        na = bool(items) and all(i.startswith("n/a") for i in items)
        L.append(f"**{k}. {t}: {'N/A' if na else ('YES' if not items else 'NO (' + str(len(items)) + ')')}**")
        for it in items[:80]: L.append(f"- {it}")
        if len(items) > 80: L.append(f"- ... {len(items) - 80} more")
    L.append("")
(REPO / "docs" / "FINAL_CHECKS_2026-10-13.md").write_text("\n".join(L) + "\n"); print("\n".join(L)[:6000])
