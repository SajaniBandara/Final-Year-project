#!/usr/bin/env python3
"""plot_phantom_current.py -- PHANTOM figures of the 2026-10-11 rerun into docs/phantom_exp23/current_rerun/figures (png + pdf), from phantom_*.csv there.
Small multiples S1-S4 (one y axis per panel, same scale), series full / baseline (TAP for S1-S2, SFTO for S3-S4) / Lightweight; fixed hue order, different markers."""
import csv
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
REPO = Path(__file__).resolve().parent.parent; D = REPO / "docs" / "phantom_exp23" / "current_rerun"; F = D / "figures"; F.mkdir(exist_ok=True)
SURF, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e3e2dc"; C = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4"]; MK = ["o", "s", "^", "D", "v"]
plt.rcParams.update({"figure.facecolor": SURF, "axes.facecolor": SURF, "savefig.facecolor": SURF, "axes.edgecolor": GRID, "axes.labelcolor": INK2, "xtick.color": INK2,
                     "ytick.color": INK2, "text.color": INK, "font.size": 8.5, "axes.spines.top": False, "axes.spines.right": False})
def rd(n): return list(csv.DictReader(open(D / n)))
def num(x):
    try: return float(x)
    except (TypeError, ValueError): return None
def save(fig, name):
    for e in ("png", "pdf"): fig.savefig(F / f"{name}.{e}", dpi=200, bbox_inches="tight")
    plt.close(fig)
def panels(rows, xkey, xs, title, name, xlabel, filt=lambda r: True, xt=None):
    fig, axs = plt.subplots(2, 2, figsize=(7.2, 5.0), sharey=True)
    for a, ax in zip((1, 2, 3, 4), axs.flat):
        rr = [r for r in rows if r["variant"] == f"S{a}" and filt(r)]
        bl = "TAP" if a <= 2 else "SFTO"
        for i, (k, lab) in enumerate((("full", "PHANTOM"), ("base", bl), ("light", "Lightweight"))):
            ys = [next((num(r[f"{k}_M1"]) for r in rr if str(r[xkey]) == str(x)), None) for x in xs]
            pts = [(x, y) for x, y in zip(xs, ys) if y is not None]
            if pts: ax.plot([p[0] for p in pts], [p[1] for p in pts], color=C[i], marker=MK[i], ms=4, lw=1.4, label=lab)
        ax.set_title(f"S{a}", loc="left", fontsize=9); ax.grid(axis="y", color=GRID, lw=0.6); ax.set_axisbelow(True); ax.set_ylim(0, 1.05)
        if xt: ax.set_xticks(xt)
        if a in (3, 4): ax.set_xlabel(xlabel)
        if a in (1, 3): ax.set_ylabel("M1")
    axs.flat[0].legend(frameon=False, fontsize=7.5, loc="lower right")
    fig.suptitle(title, x=0.01, ha="left", fontsize=10); fig.tight_layout(); save(fig, name)
e1 = rd("phantom_exp1.csv")
panels(e1, "p", [20, 40, 60, 80, 100], "PHANTOM Exp 1: penetration (delay 100 ms for S1, S2)", "phantom_exp1_penetration", "attack percentage p (%)", filt=lambda r: r["delay_ms"] in ("", "100"), xt=[20, 40, 60, 80, 100])
panels(rd("phantom_exp2.csv"), "speed_kmh", [10, 40, 70, 100, 130, 150], "PHANTOM Exp 2: vehicular speed, p = 60 %", "phantom_exp2_speed", "road speed limit (km/h)", xt=[10, 40, 70, 100, 130, 150])
panels(rd("phantom_exp3.csv"), "N", [100, 160, 220, 280, 340, 400], "PHANTOM Exp 3: scalability, p = 40 %", "phantom_exp3_scale", "vehicles N", xt=[100, 160, 220, 280, 340, 400])
e4 = rd("phantom_exp4.csv"); ao = ["0.1", "0.28", "0.46", "0.64", "0.82", "1.0"]
fig, ax = plt.subplots(figsize=(5.4, 3.3))
for i, a in enumerate((1, 2)):
    for j, (k, lab) in enumerate((("full", "PHANTOM"), ("base", "TAP"))):
        ys = [next((num(r[f"{k}_M1"]) for r in e4 if r["variant"] == f"S{a}" and r["aoei"] == x), None) for x in ao]
        ax.plot([float(x) for x in ao], ys, color=C[j], marker=MK[i], ms=4.5, lw=1.5, ls="-" if i == 0 else "--", label=f"{lab} S{a}")
ax.set_xlabel("attack observable evidence index (targeting ratio)"); ax.set_ylabel("M1"); ax.set_ylim(0, 1.05); ax.grid(axis="y", color=GRID, lw=0.6); ax.legend(frameon=False, fontsize=7.5, ncol=2)
ax.set_title("PHANTOM Exp 4: decreasing evidence (S1 solid, S2 dashed)", loc="left", fontsize=10); save(fig, "phantom_exp4_aoei")
a13 = rd("phantom_ab13.csv"); sp = [10, 40, 60, 70, 100, 130, 140, 150]
fig, axs = plt.subplots(1, 3, figsize=(8.4, 3.0), sharey=True)
for ax, d in zip(axs, (18, 21, 25)):
    for i, (k, lab) in enumerate((("adaptive_M1", "mobility-adjusted"), ("static_M1", "static 24.6 ms"))):
        ax.plot(sp, [next((num(r[k]) for r in a13 if r["speed_kmh"] == str(s) and r["delay_ms"] == str(d)), None) for s in sp], color=C[i], marker=MK[i], ms=4, lw=1.4, label=lab)
    ax.set_title(f"injected delay {d} ms", loc="left", fontsize=9); ax.set_xlabel("speed (km/h)"); ax.grid(axis="y", color=GRID, lw=0.6); ax.set_ylim(0, 0.8)
axs[0].set_ylabel("M1 (S1)"); axs[0].legend(frameon=False, fontsize=7.5); fig.suptitle("PHANTOM AB13: mobility-adjusted vs static threshold", x=0.01, ha="left", fontsize=10); fig.tight_layout(); save(fig, "phantom_ab13_threshold")
ab = rd("phantom_ablations.csv"); arms = ["full", "AB1 no OBU stage", "AB7 quarantine off", "AB8 single-RSU commit", "AB9 no isolation", "AB12 legitimise"]
fig, ax = plt.subplots(figsize=(6.6, 3.3)); w = 0.14
for i, arm in enumerate(arms):
    r = next((x for x in ab if x["arm"] == arm and x["p"] == "40"), None)
    ax.bar([k + (i - 2.5) * w for k in range(4)], [num(r[f"S{a}_M1"]) or 0 for a in (1, 2, 3, 4)] if r else [0] * 4, width=w - 0.02, color=C[i % 5] if i < 5 else "#7a7a75", label=arm)
ax.set_xticks(range(4)); ax.set_xticklabels(["S1", "S2", "S3", "S4"]); ax.set_ylabel("M1 at p = 40 %"); ax.set_ylim(0, 1.05); ax.grid(axis="y", color=GRID, lw=0.6); ax.set_axisbelow(True)
ax.legend(frameon=False, fontsize=7, ncol=3, loc="lower left"); ax.set_title("PHANTOM ablations (detection-only M1; mitigation arms equal full by design)", loc="left", fontsize=10); save(fig, "phantom_ablations_p40")
print("figures written")
