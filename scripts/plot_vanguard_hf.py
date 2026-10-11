#!/usr/bin/env python3
"""plot_vanguard_hf.py -- VANGUARD-HF result figures (png + pdf) in docs/vanguard_hf/figures from the committed tables (scripts/vanguard_report_tables.py).
Same rules as plot_hydra_nexus.py: one y axis, fixed hue order, a different marker per series, direct end labels, recessive grid."""
import csv
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
REPO = Path(__file__).resolve().parent.parent; D = REPO / "docs" / "vanguard_hf"; (D / "figures").mkdir(exist_ok=True)
SURF, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e3e2dc"
C = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4"]; MK = ["o", "s", "^", "D", "v"]
plt.rcParams.update({"figure.facecolor": SURF, "axes.facecolor": SURF, "savefig.facecolor": SURF, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "text.color": INK, "font.size": 9, "axes.spines.top": False, "axes.spines.right": False})
def rd(n): return list(csv.DictReader(open(D / n)))
def num(x):
    try: return float(x)
    except (TypeError, ValueError): return None
def save(fig, name):
    for e in ("png", "pdf"): fig.savefig(D / "figures" / f"{name}.{e}", dpi=200, bbox_inches="tight")
    plt.close(fig)
def spread(ys, gap):
    order = sorted(range(len(ys)), key=lambda i: ys[i]); out = list(ys)
    for a, b in zip(order, order[1:]):
        if out[b] - out[a] < gap: out[b] = out[a] + gap
    return out
def line_chart(xs, series, xlabel, ylabel, title, name, ylim=None, xticks=None, w=5.4):
    fig, ax = plt.subplots(figsize=(w, 3.4))
    for i, (lab, ys) in enumerate(series):
        pts = [(x, y) for x, y in zip(xs, ys) if y is not None]
        ax.plot([p[0] for p in pts], [p[1] for p in pts], color=C[i], marker=MK[i], ms=4.5, lw=1.6, label=lab)
    ax.grid(axis="y", color=GRID, lw=0.6); ax.set_axisbelow(True); ax.legend(frameon=False, fontsize=8, loc="best")
    if ylim: ax.set_ylim(*ylim)
    if xticks: ax.set_xticks(xticks)
    ax.set_xlabel(xlabel); ax.set_ylabel(ylabel); ax.set_title(title, loc="left", fontsize=10)
    lo, hi = ax.get_ylim(); xr = ax.get_xlim(); xe = xs[-1] + (xr[1] - xr[0]) * 0.02
    ends = [(lab, [y for y in ys if y is not None][-1]) for lab, ys in series if any(y is not None for y in ys)]
    yl = spread([e[1] for e in ends], 0.055 * (hi - lo))
    ax.set_xlim(xr[0], xr[1] + (xr[1] - xr[0]) * 0.25)
    for (lab, y), y2 in zip(ends, yl): ax.annotate(lab, (xe, y2), va="center", fontsize=8, annotation_clip=False)
    save(fig, name)
METH = [("VANGUARD-HF", "VANGUARD-HF"), ("Lightweight", "Lightweight"), ("adapted eFADE", "adapted eFADE")]
e1 = rd("vanguard_exp1.csv"); ps = [20, 40, 60, 80, 100]
for it in (25, 50, 100):
    line_chart(ps, [(lab, [num(r["macro_M1"]) for r in e1 if r["method"] == m and r["intensity_pct"] == str(it) and r["x"] == str(p)][0] if False else
                     next((num(r["macro_M1"]) for r in e1 if r["method"] == m and r["intensity_pct"] == str(it) and r["x"] == str(p)), None) for p in ps]) for m, lab in METH],
               "attack percentage p (%)", "macro M1 (S5-S8)", f"VANGUARD-HF Exp 1: forwarding intensity {it} %", f"vanguard_exp1_intensity{it}", ylim=(0, 0.8), xticks=ps)
def series(rows, xs, key="x"): return [(lab, [next((num(r["macro_M1"]) for r in rows if r["method"] == m and r[key] == str(x)), None) for x in xs]) for m, lab in METH]
e2 = rd("vanguard_exp2.csv"); sp = [10, 40, 70, 100, 130, 150]
line_chart(sp, series(e2, sp), "road speed limit (km/h)", "macro M1 (S5-S8)", "VANGUARD-HF Exp 2: vehicular speed, p = 60 %", "vanguard_exp2_speed", ylim=(0, 0.8), xticks=sp)
e3 = rd("vanguard_exp3.csv"); ns = [100, 160, 220, 280, 340, 400]
line_chart(ns, series(e3, ns), "vehicles N (p = 40 %)", "macro M1 (S5-S8)", "VANGUARD-HF Exp 3: scalability", "vanguard_exp3_scale", ylim=(0, 0.8), xticks=ns)
e4 = rd("vanguard_exp4.csv"); ao = [0.1, 0.28, 0.46, 0.64, 0.82, 1.0]
line_chart(ao, series(e4, ao), "attack observable evidence index (AOEI)", "macro M1 (S5-S8)", "VANGUARD-HF Exp 4: decreasing evidence (selectivity and d_div)", "vanguard_exp4_aoei", ylim=(0, 0.8), xticks=ao)
ab = rd("vanguard_ablations.csv")
arms = ["full", "AB1 no OBU stage", "AB4 direct hop lookup", "AB6 witness penalty off", "AB7 quarantine off"]
fig, ax = plt.subplots(figsize=(6.4, 3.3)); w = 0.16
for i, arm in enumerate(arms):
    r = next((x for x in ab if x["arm"] == arm and x["p"] == "40"), None)
    ys = [num(r[f"S{a}_M1"]) or 0 for a in (5, 6, 7, 8)] if r else [0] * 4
    ax.bar([k + (i - 2) * w for k in range(4)], ys, width=w - 0.02, color=C[i], label=arm)
ax.set_xticks(range(4)); ax.set_xticklabels(["S5", "S6", "S7", "S8"]); ax.set_ylabel("M1 at p = 40 %"); ax.set_ylim(0, 0.8)
ax.grid(axis="y", color=GRID, lw=0.6); ax.set_axisbelow(True); ax.legend(frameon=False, fontsize=7.5, ncol=2, loc="upper left")
ax.set_title("VANGUARD-HF ablations (detection-only M1)", loc="left", fontsize=10); save(fig, "vanguard_ablations_p40")
print("figures written")
