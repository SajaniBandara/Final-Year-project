#!/usr/bin/env python3
"""ab_offline_report.py -- AB2, AB3, AB5 tables from lstm_pipeline/ab_offline/*.json (3 training seeds each; mean +- sd; seed 1 never decides)."""
import glob, json, statistics as st
from collections import defaultdict
from pathlib import Path
REPO = Path(__file__).resolve().parent.parent
R = defaultdict(list)
for f in glob.glob(str(REPO / "lstm_pipeline/ab_offline/*.json")):
    d = json.load(open(f)); R[(d["arm"], d["agg"], round(d["rho"], 2))].append(d)
def ms(v): return (st.mean(v), st.pstdev(v)) if len(v) > 1 else (v[0], 0.0)
def line(d_list, split="val", key="pooled_A1A2A5-8+benign", f="MCC"):
    m, s = ms([d[split][key][f] for d in d_list]); return f"{m:.3f} +- {s:.3f}"
out = []
out.append("AB2 federated vs centralised (pooled MCC A1,A2,A5-A8 + benign; 3 seeds)")
for name, key in (("federated (BRFA-v2)", ("fed", "brfa", 0.0)), ("centralised", ("central", "brfa", 0.0))):
    d = R.get(key, [])
    if d: out.append(f"  {name:22s} val {line(d)}  test {line(d,'test')}  DR {line(d,'val',f='DR')} FPR {line(d,'val',f='FPR')}  raw rows leaving RSUs {d[0]['raw_rows_leaving_rsus']}")
out.append("AB3 zeroed proof column (pooled MCC; per-variant MCC val)")
for name, key in (("full (11 features)", ("fed", "brfa", 0.0)), ("pi_delay zeroed (col 3)", ("zero3", "brfa", 0.0)), ("pi_hop zeroed (col 4)", ("zero4", "brfa", 0.0))):
    d = R.get(key, [])
    if d: out.append(f"  {name:24s} pooled val {line(d)} | " + " ".join(f"A{a} {ms([x['val'][f'A{a}']['MCC'] for x in d])[0]:.2f}" for a in range(1, 9)))
out.append("AB5 poisoned fraction (50x-scaled submissions), pooled val MCC and Delta_poison = MCC(0) - MCC(rho)")
base = {}
for agg in ("brfa", "fedavg"):
    d0 = R.get(("poison", agg, 0.0), [])
    if d0: base[agg] = ms([x["val"]["pooled_A1A2A5-8+benign"]["MCC"] for x in d0])[0]
for rho in (0.0, 0.05, 0.10, 0.15, 0.20, 0.25):
    cells = []
    for agg in ("brfa", "fedavg"):
        d = R.get(("poison", agg, rho), [])
        if d:
            m, s = ms([x["val"]["pooled_A1A2A5-8+benign"]["MCC"] for x in d]); col = sum(1 for x in d if x.get("collapsed"))
            cells.append(f"{agg} {m:.3f}+-{s:.3f} (delta {base[agg]-m:+.3f}" + (f", diverged in {col} of {len(d)} seeds" if col else "") + ")")
    out.append(f"  rho {rho:.2f}: " + " | ".join(cells))
txt = "\n".join(out); print(txt); (REPO / "docs" / "ab_offline_results.txt").write_text(txt + "\n")
