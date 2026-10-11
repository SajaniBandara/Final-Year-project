#!/usr/bin/env python3
"""score_gate3.py -- gate 2026-10-12 table: per (variant, p, seed, arm, mode) M1/DR/FPR, S1 false alarms, honest quarantined, containment, and the
reference seed-1 closed-loop containment of the pre-rebuild runs. Output docs/gate3/GATE3.md and gate3.csv."""
import csv, glob, sys
from collections import defaultdict
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
REPO = Path(__file__).resolve().parent.parent; OUT = REPO / "docs" / "gate3"; NV, NR = 200, 64

def ev_file(tag):
    f = glob.glob(str(RES / f"events_Attack*_{tag}.csv")); return f[0] if f else None

def summarize(tag):
    f = ev_file(tag)
    if not f: return None
    ev = es.parse(f); per, s = es.score(ev, NV, NR)
    attackers = {n for (c, n) in ev["act"] if NV <= n < NV + NR} | {n for n in ev["atk"] if n >= NV}
    veh_atk = {n for n in ev["atk"] if n < NV}
    q_h_veh = sum(1 for n in ev["qua"] if n < NV and n not in ev["atk"])
    q_h_rsu = sum(1 for n, c in ev["qua"].items() if NV <= n < NV + NR and not any(cc <= c and nn == n for (cc, nn) in ev["act"]))
    q_t = sum(1 for n in ev["qua"] if n in attackers or n in veh_atk)
    n_att = len(attackers) + len(veh_atk)
    return dict(tag=tag, commit=s["commit"], M1=s["M1"], DR=s["DR"], FPR=s["FPR"], TP=s["TP"], FP=s["FP"], FN=s["FN"], TN=s["TN"],
                S1_FP=s["fp_by_src"].get("S1", 0), S2_FP=s["fp_by_src"].get("S2", 0), LSTM_FP=s["fp_by_src"].get("LSTM", 0), TAP_FP=s["fp_by_src"].get("TAP", 0),
                honest_veh=q_h_veh, honest_rsu=q_h_rsu, honest_veh_pct=100.0 * q_h_veh / NV, attackers=n_att, contained=q_t,
                contain_pct=(100.0 * q_t / n_att if n_att else float("nan")), enforcement=ev["cfg"].get("enforcement", "?"))

def main():
    rows = []
    for f in sorted(glob.glob(str(RES / "events_Attack*_g3_*.csv"))):
        tag = Path(f).stem.split("_seed")[-1].split("_", 1)[1]
        r = summarize(tag)
        if not r: continue
        parts = tag.split("_g3_")[1].split("_")   # A1 p20 s2 full do
        r.update(attack=parts[0], p=parts[1], seed=parts[2], arm=parts[3], mode=parts[4]); rows.append(r)
    with open(OUT / "gate3.csv", "w", newline="") as fh:
        if rows:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    def f4(x): return "nan" if x != x else f"{x:.3f}"
    L = ["# Gate 2026-10-12 (attribution rebuild)", "", f"{len(rows)} runs. Commit {rows[0]['commit'] if rows else '?'}. M1/DR/FPR event-scored (45 s warm-up).", ""]
    L += ["## Detection only: M1, FP and S1 false alarms (full vs AB1 vs AB6 vs TAP)", "",
          "| attack | p | seed | arm | M1 | DR | FPR | FP | S1 FP | S2 FP | LSTM FP | TP+FN |", "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in sorted([r for r in rows if r["mode"] == "do"], key=lambda r: (r["attack"], r["p"], r["seed"], r["arm"])):
        L.append(f"| {r['attack']} | {r['p']} | {r['seed']} | {r['arm']} | {f4(r['M1'])} | {f4(r['DR'])} | {f4(r['FPR'])} | {r['FP']} | {r['S1_FP']} | {r['S2_FP']} | {r['LSTM_FP']} | {r['TP']+r['FN']} |")
    L += ["", "## Closed loop: honest quarantined and containment", "",
          "| attack | p | seed | arm | honest vehicles quarantined | % of 200 | honest RSUs | attackers | contained | contained % | M1 (CL) |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in sorted([r for r in rows if r["mode"] == "cl"], key=lambda r: (r["attack"], r["p"], r["seed"], r["arm"])):
        L.append(f"| {r['attack']} | {r['p']} | {r['seed']} | {r['arm']} | {r['honest_veh']} | {r['honest_veh_pct']:.1f} | {r['honest_rsu']} | {r['attackers']} | {r['contained']} | {r['contain_pct']:.0f} | {f4(r['M1'])} |")
    # checks
    L += ["", "## Pass checks", ""]
    idx = {(r["attack"], r["p"], r["seed"], r["arm"], r["mode"]): r for r in rows}
    for (a, p, s, arm, m), r in sorted(idx.items()):
        if arm in ("ab1", "ab6") and m == "do" and (a, p, s, "full", "do") in idx:
            fu = idx[(a, p, s, "full", "do")]
            L.append(f"- {a} p{p[1:]} seed {s[1:]}: {arm.upper()} M1 {f4(r['M1'])} vs full {f4(fu['M1'])} -> {'PASS' if not (r['M1'] > fu['M1'] + 0.01) else 'FAIL (ablated arm above full by > 0.01)'}")
    for r in rows:
        if r["mode"] == "cl" and r["arm"] == "full":
            L.append(f"- {r['attack']} p{r['p'][1:]} seed {r['seed'][1:]} CL: honest vehicles quarantined {r['honest_veh_pct']:.1f} % -> {'PASS' if r['honest_veh_pct'] <= 5 else 'FAIL (> 5 %)'}")
    (OUT / "GATE3.md").write_text("\n".join(L) + "\n"); print("\n".join(L))
main()
