#!/usr/bin/env python3
"""hydra_report.py -- Hydra attack-effectiveness table: pooled breach rate per configuration and penetration.
Breach rate of a variant = share of its targeted packets whose promise was broken, measured on the run's own series file after the 45 s warm-up:
  deadline variants A1-A4   : tvr_violated / tvr_crit      (safety-critical RSU-hop observations delivered later than Delta_max)
  destination variants A5-A8: ucr_duplicates / allseen_pkts, capped at 1 (unauthorised copies the attacker sent / distinct packets observed). The
                               eavesdrop counter (ucr_all_copies) is NOT used: it also counts ambient overhearing (1,564 distinct packets against 105
                               copies sent in the A6 low-speed run), so it saturates and says nothing about the attack.
Pooled = macro mean over the eight variants (and the benign anchor's false-breach level is printed beside it). No defence is active in any run.
usage: hydra_report.py   -> docs/hydra/hydra_breach.csv"""
import csv, glob, json
from pathlib import Path
REPO = Path(__file__).resolve().parent.parent
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
def breach(tag, a, warm=45):
    f = glob.glob(str(RES / f"series_Attack*_{tag}.csv"))
    if not f: return None
    rows = [l for l in open(f[0]) if l[:1].isdigit()]
    hdr = [h.strip() for h in [l for l in open(f[0]) if l.startswith("cycle")][0].split(",")]
    ix = {h: i for i, h in enumerate(hdr)}
    num = den = 0.0
    for l in rows:
        p = l.strip().split(",")
        if int(p[0]) < warm: continue
        if a <= 4: num += float(p[ix["tvr_violated"]]); den += float(p[ix["tvr_crit"]])
        else:      num += float(p[ix["ucr_duplicates"]]); den += float(p[ix["allseen_pkts"]])
    return min(1.0, num / den) if (den and a >= 5) else (num / den if den else float("nan"))
def main():
    man = json.loads((REPO / "docs" / "hydra" / "hydra_manifest.json").read_text())
    out = []
    for cfg in ("neither", "mobility", "compromise", "both"):
        b = [j for j in man if j["hydra_cfg"] == cfg and j["attack"] == 0]
        benign = breach(b[0]["tag"], 1) if b else None
        for p in (20, 40, 60, 80, 100):
            row = dict(config=cfg, p=p)
            vals = []
            for a in range(1, 9):
                tag = f"hy_{cfg}_A{a}_p{p}"
                v = breach(tag, a); row[f"A{a}"] = None if v is None else round(v, 4)
                if v is not None and v == v: vals.append(v)
            row["pooled_macro"] = round(sum(vals) / len(vals), 4) if len(vals) == 8 else None
            row["benign_tvr"] = None if benign is None else round(benign, 4)
            out.append(row)
    with open(REPO / "docs" / "hydra" / "hydra_breach.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
    for r in out: print(r)
if __name__ == "__main__": main()
