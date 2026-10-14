#!/usr/bin/env python3
"""nexus_n3_layers.py -- N3 layer ablations shown by what each layer protects (supervisor 2026-10-12, N2): No-LSTM by M1, No-Crypto by M7 and M10, No-ZeroTrust by
UFCR, failover events and M5 (failover time). Full from the same N1 runs. Output docs/nexus/nexus_n3_layers.csv (p = 100 shows DR only for M1)."""
import csv, glob, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
REPO = Path(__file__).resolve().parent.parent
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
def last(tag):
    f = glob.glob(str(RES / f"MOBIGUARD_Attack*_{tag}.csv"))
    if not f: return {}
    r = list(csv.reader(open(f[0]))); h = [x.strip().lstrip("# ") for x in r[0]]; return {k: r[-1][i].strip() for i, k in enumerate(h)}
def fl(x):
    try: return float(x)
    except (TypeError, ValueError): return None
def m1_dr(tag):
    f = glob.glob(str(RES / f"events_Attack*_{tag}.csv"))
    if not f: return None, None
    _, s = es.score(es.parse(f[0]), 200, 64, 181, es.WARMUP_S); return s["M1"], s["DR"]
rows = []
for p in (20, 40, 60, 80, 100):
    for lay, lab in (("full", "Full"), ("nolstm", "No-LSTM"), ("nocrypto", "No-Crypto"), ("nozerotrust", "No-ZeroTrust")):
        r = dict(p=p, layer=lab)
        m1 = []; dr = []; m7 = []; ts = nh = 0.0; uf = []; fo = 0.0; fmax = 0.0
        for a in range(1, 9):
            do = f"nx_n1_A{a}_p{p}_full_do" if lay == "full" else f"nx_n3_{lay}_A{a}_p{p}_{lay}_do"
            cl = f"nx_n1_A{a}_p{p}_full_cl" if lay == "full" else f"nx_n3_{lay}_A{a}_p{p}_{lay}_cl"
            a1, d1 = m1_dr(do)
            if a1 is not None and a1 == a1: m1.append(a1)
            if d1 is not None and d1 == d1: dr.append(d1)
            c = last(cl)
            if c:
                if fl(c.get("o_crypto_bytes_pkt")) is not None: m7.append(fl(c["o_crypto_bytes_pkt"]))
                ts += fl(c.get("m10_raw_ts_exposed")) or 0; nh += fl(c.get("m10_next_hop_exposed")) or 0
                if a in (1, 3, 5, 7) and fl(c.get("UFCR")) is not None: uf.append(fl(c["UFCR"]))
                fo += fl(c.get("ctrl_failover_events")) or 0; fmax = max(fmax, fl(c.get("ctrl_failover_max_ms")) or 0)
        r["macro_M1"] = "n/a (p=100: DR only)" if p == 100 else (f"{sum(m1)/len(m1):.4f}" if len(m1) == 8 else "")
        r["macro_DR"] = f"{sum(dr)/len(dr):.4f}" if dr else ""
        r["M7_bytes_per_pkt"] = f"{sum(m7)/len(m7):.0f}" if m7 else ""
        r["M10_raw_timestamps_exposed"] = f"{ts:.0f}"; r["M10_next_hops_exposed"] = f"{nh:.0f}"
        r["UFCR_pct_CP_variants"] = f"{sum(uf)/len(uf):.1f}" if uf else ""
        r["failover_events"] = f"{fo:.0f}"; r["M5_failover_max_ms"] = f"{fmax:.0f}"
        rows.append(r)
with open(REPO / "docs/nexus/nexus_n3_layers.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
for r in rows: print(r)
