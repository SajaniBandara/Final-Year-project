#!/usr/bin/env python3
"""plot_hydra_nexus.py -- result figures for the Hydra letter and the NEXUS article, from the committed tables.
Hydra : docs/hydra/figures/hydra_breach_pooled.(png|pdf), hydra_breach_by_variant.(png|pdf)
NEXUS : docs/nexus/figures/nexus_n1_macro_m1, nexus_n2_vehicles, nexus_n3_layers, nexus_n3_by_variant
Rules (dataviz): one y axis, series in fixed hue order with a different marker per series and a direct label (the palette's contrast WARN is relieved by the
labels and by the CSV table next to each figure), thin lines, recessive grid, text in ink colours."""
import csv
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
REPO = Path(__file__).resolve().parent.parent
HY, NX = REPO / "docs" / "hydra", REPO / "docs" / "nexus"
for d in (HY / "figures", NX / "figures"): d.mkdir(exist_ok=True)
SURF, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e3e2dc"
C = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4"]       # validated categorical order (blue, orange, aqua, yellow, magenta)
MK = ["o", "s", "^", "D", "v"]
plt.rcParams.update({"figure.facecolor": SURF, "axes.facecolor": SURF, "savefig.facecolor": SURF, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "text.color": INK, "font.size": 9, "axes.spines.top": False, "axes.spines.right": False})
def save(fig, d, name):
    for ext in ("png", "pdf"): fig.savefig(d / "figures" / f"{name}.{ext}", dpi=200, bbox_inches="tight")
    plt.close(fig)
def spread(ys, gap):
    """Move end-of-line label positions apart (sorted bottom-up) so no two labels overlap; the line itself is untouched."""
    order = sorted(range(len(ys)), key=lambda i: ys[i]); out = list(ys)
    for a, b_ in zip(order, order[1:]):
        if out[b_] - out[a] < gap: out[b_] = out[a] + gap
    return out
def end_labels(ax, x, items, gap_frac=0.055):
    lo, hi = ax.get_ylim(); ys = spread([y for _, y, _ in items], gap_frac * (hi - lo))
    for (name, y, col), yl in zip(items, ys):
        ax.annotate(name, (x, y), xytext=(x + 0.0, yl), textcoords="data", xycoords="data", va="center", fontsize=8, color=INK,
                    arrowprops=dict(arrowstyle="-", color=GRID, lw=0.6, shrinkA=0, shrinkB=2) if abs(yl - y) > 1e-9 else None,
                    annotation_clip=False)
def lines(ax, xs, series, labels_dx=0.0):
    for i, (name, ys) in enumerate(series):
        ax.plot(xs, ys, color=C[i], marker=MK[i], ms=4.5, lw=1.6, label=name)
    ax.grid(axis="y", color=GRID, lw=0.6); ax.set_axisbelow(True)
    ax.figure.canvas.draw()
    lo, hi = ax.get_ylim(); xr = ax.get_xlim(); off = (xr[1] - xr[0]) * 0.025
    end_labels(ax, xs[-1] + off, [(n, ys[-1], C[i]) for i, (n, ys) in enumerate(series)])
    ax.legend(frameon=False, fontsize=8, loc="upper left")
# ---------------- Hydra
rows = list(csv.DictReader(open(HY / "hydra_breach.csv")))
cfgs = [("neither", "neither"), ("mobility", "mobility only"), ("compromise", "compromise only"), ("both", "both")]
ps = [20, 40, 60, 80, 100]
fig, ax = plt.subplots(figsize=(5.2, 3.3))
lines(ax, ps, [(lab, [float(r["pooled_macro"]) for r in rows if r["config"] == k]) for k, lab in cfgs])
ax.set_xlabel("attack percentage p (%)"); ax.set_ylabel("pooled breach rate (macro mean of 8 variants)"); ax.set_xticks(ps); ax.set_ylim(0, 0.7)
ax.set_xlim(15, 118); ax.set_title("Hydra: attack effectiveness, no defence", loc="left", fontsize=10)
save(fig, HY, "hydra_breach_pooled")
fig, ax = plt.subplots(figsize=(6.4, 3.3)); w = 0.2
for i, (k, lab) in enumerate(cfgs):
    ys = [float(next(r for r in rows if r["config"] == k and r["p"] == "60")[f"A{a}"]) for a in range(1, 9)]
    ax.bar([a + (i - 1.5) * w for a in range(1, 9)], ys, width=w - 0.02, color=C[i], label=lab)
ax.set_xticks(range(1, 9)); ax.set_xticklabels([f"S{a}" for a in range(1, 9)]); ax.set_ylabel("breach rate at p = 60 %"); ax.set_ylim(0, 1.05)
ax.grid(axis="y", color=GRID, lw=0.6); ax.set_axisbelow(True); ax.legend(frameon=False, fontsize=8, ncol=4, loc="upper left")
ax.set_title("Hydra: breach rate by variant (deadline S1-S4, destination S5-S8)", loc="left", fontsize=10)
save(fig, HY, "hydra_breach_by_variant")
# ---------------- NEXUS
def rd(n): return list(csv.DictReader(open(NX / n)))
n1 = rd("nexus_n1.csv"); n2 = rd("nexus_n2.csv"); n3 = rd("nexus_n3.csv")
M = [("full", "NEXUS"), ("light", "Lightweight"), ("tap", "TAP"), ("sfto", "SFTO-Guard"), ("efade", "eFADE")]
fig, ax = plt.subplots(figsize=(5.4, 3.4))
lines(ax, ps, [(lab, [float(r["macro_M1"]) for r in n1 if r["method"] == k]) for k, lab in M])
ax.set_xlabel("attack percentage p (%)"); ax.set_ylabel("macro M1 (MCC over the 8 variants)"); ax.set_xticks(ps); ax.set_ylim(0, 0.85); ax.set_xlim(15, 125)
ax.set_title("NEXUS N1: eight variants pooled, Manhattan", loc="left", fontsize=10); save(fig, NX, "nexus_n1_macro_m1")
Ns = [100, 160, 220, 280, 340, 400]
fig, ax = plt.subplots(figsize=(5.4, 3.4))
lines(ax, Ns, [(lab, [float(r["macro_M1"]) for r in n2 if r["method"] == k]) for k, lab in M[:3]])
ax.set_xlabel("vehicles N (p = 40 %)"); ax.set_ylabel("macro M1"); ax.set_xticks(Ns); ax.set_ylim(0, 0.85); ax.set_xlim(90, 470)
ax.set_title("NEXUS N2: scalability", loc="left", fontsize=10); save(fig, NX, "nexus_n2_vehicles")
L = [("full", "Full NEXUS"), ("nocrypto", "No-Crypto"), ("nolstm", "No-LSTM"), ("nozerotrust", "No-ZeroTrust")]
fig, ax = plt.subplots(figsize=(5.4, 3.4)); n3_items = []
for i, (k, lab) in enumerate(L):
    ys = [float(r["macro_M1"]) for r in n3 if r["method"] == k]
    ax.plot(ps, ys, color=C[i], marker=MK[i], ms=5 if k != "nocrypto" else 8, mfc="none" if k == "nocrypto" else C[i], lw=1.6 if k != "nocrypto" else 1.0,
            ls="--" if k == "nocrypto" else "-", label=lab)
    n3_items.append((lab + (" (= Full)" if k == "nocrypto" else ""), ys[-1], C[i]))
ax.grid(axis="y", color=GRID, lw=0.6); ax.set_axisbelow(True); ax.legend(frameon=False, fontsize=8, loc="lower left")
ax.set_xlabel("attack percentage p (%)"); ax.set_ylabel("macro M1"); ax.set_xticks(ps); ax.set_ylim(0.3, 0.8); ax.set_xlim(15, 135)
end_labels(ax, ps[-1] + 3, n3_items, gap_frac=0.05)
ax.set_title("NEXUS N3: layer ablation (detection)", loc="left", fontsize=10); save(fig, NX, "nexus_n3_layers")
fig, ax = plt.subplots(figsize=(6.4, 3.3)); w = 0.2
for i, (k, lab) in enumerate(L):
    r = next(x for x in n3 if x["method"] == k and x["x"] == "40")
    ax.bar([a + (i - 1.5) * w for a in range(1, 9)], [float(r[f"A{a}_M1"]) for a in range(1, 9)], width=w - 0.02, color=C[i], label=lab)
ax.set_xticks(range(1, 9)); ax.set_xticklabels([f"S{a}" for a in range(1, 9)]); ax.set_ylabel("M1 at p = 40 %"); ax.set_ylim(0, 1.05)
ax.grid(axis="y", color=GRID, lw=0.6); ax.set_axisbelow(True); ax.legend(frameon=False, fontsize=8, ncol=4, loc="upper left")
ax.set_title("NEXUS N3: per variant", loc="left", fontsize=10); save(fig, NX, "nexus_n3_by_variant")
print("figures written")
