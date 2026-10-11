import sys, glob, csv
sys.path.insert(0, 'scripts'); import event_scorer as es
from pathlib import Path
R = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
def sc(tag, mask=None):
    f = glob.glob(str(R / f"events_Attack*_{tag}.csv"))
    if not f: return None
    ev = es.parse(f[0]); _, s = es.score(ev, 200, 64, 181, 45.0, False, mask); return s
def row(tag):
    f = glob.glob(str(R / f"MOBIGUARD_Attack*_{tag}.csv"))
    if not f: return {}
    r = list(csv.reader(open(f[0]))); h = [x.strip().lstrip('# ') for x in r[0]]; return {k: r[-1][i].strip() for i, k in enumerate(h)}
print("(1) controller-compromise model on/off, detection only (full arm must not move)")
for a in (5, 7):
    for s in (2, 3):
        x, y = sc(f"c2_ctrl0_A{a}_s{s}"), sc(f"c2_ctrl1_A{a}_s{s}")
        if x and y: print(f" A{a} s{s}: off TP/FP/FN/TN {x['TP']}/{x['FP']}/{x['FN']}/{x['TN']} M1 {x['M1']:.4f} | on {y['TP']}/{y['FP']}/{y['FN']}/{y['TN']} M1 {y['M1']:.4f}")
print("(2) eFADE path: fixed vs refreshed each epoch (FADE bit only)")
tot = {0: [], 1: []}
for a in (5, 6, 7, 8):
    for s in (2, 3):
        for fr in (0, 1):
            x = sc(f"c2_fade{fr}_A{a}_s{s}", 1 << 16)
            if x: tot[fr].append(x['M1']); print(f" A{a} s{s} refresh={fr}: M1 {x['M1']:.3f} DR {x['DR']:.3f} FPR {x['FPR']:.3f} FADE decisions {x['fire_totals'].get('FADE')}")
for fr in (0, 1):
    if tot[fr]: print(f"  mean M1 refresh={fr}: {sum(tot[fr])/len(tot[fr]):.4f} over {len(tot[fr])} runs")
print("(3) local forwarding suspension (HOLD_FORWARD) on/off")
for a in (1, 2):
    for s in (2, 3):
        for arm in ("full", "ab1"):
            line = f" A{a} s{s} {arm}:"
            for lq in (0, 1):
                d = sc(f"c2_hold{lq}_{arm}_A{a}_s{s}_do"); c = row(f"c2_hold{lq}_{arm}_A{a}_s{s}_cl")
                line += f" hold{lq}: M1 {d['M1']:.3f} DR {d['DR']:.3f} FPR {d['FPR']:.3f}" if d else " (missing)"
                line += f" PDR {c.get('avg_PDR','?')} lat {c.get('avg_lat_ms','?')}ms |"
            print(line)
