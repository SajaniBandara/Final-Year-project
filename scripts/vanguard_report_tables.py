#!/usr/bin/env python3
"""vanguard_report_tables.py -- VANGUARD-HF result tables from the event logs (detection-only runs for M1/DR/FPR, closed-loop CSV rows for M4/M11 columns).
Outputs docs/vanguard_hf/vanguard_exp1.csv ... exp5.csv, vanguard_ablations.csv.  Scoring = event_scorer defaults (HF truth latched, witness quorum alarms
counted for A7/A8, baseline bits excluded from MOBIGUARD's own score; eFADE scored on its bit).  Macro = mean over S5-S8."""
import csv, glob, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
REPO = Path(__file__).resolve().parent.parent; OUT = REPO / "docs" / "vanguard_hf"
RES = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
HF = (5, 6, 7, 8)
def score(tag, n=200, mask=None):
    f = glob.glob(str(RES / f"events_Attack*_{tag}.csv"))
    if not f: return None
    _, s = es.score(es.parse(f[0]), n, 64, 181, es.WARMUP_S, False, mask); return s
def last(tag):
    f = glob.glob(str(RES / f"MOBIGUARD_Attack*_{tag}.csv"))
    if not f: return {}
    r = list(csv.reader(open(f[0]))); h = [x.strip().lstrip("# ") for x in r[0]]; return {k: r[-1][i].strip() for i, k in enumerate(h)}
def f3(x): return "" if x is None or x != x else f"{x:.3f}"
def method_row(x, cfg_of, methods, n_of=lambda x: 200):
    rows = []
    for m, lab in methods:
        per = {}
        for a in HF:
            tag = f"vg_{cfg_of(a)}_{'full' if m == 'efade' else m}_do"; mask = (1 << 16) if m == "efade" else None
            per[a] = score(tag, n_of(x), mask)
        ok = [v for v in per.values() if v]
        r = dict(x=x, method=lab)
        for a in HF: r[f"S{a}_M1"] = f3(per[a]["M1"]) if per[a] else ""
        if len(ok) == 4:
            r["macro_M1"] = f3(sum(v["M1"] for v in ok) / 4); r["macro_DR"] = f3(sum(v["DR"] for v in ok) / 4); r["macro_FPR"] = f3(sum(v["FPR"] for v in ok) / 4)
        rows.append(r)
    return rows
def hf_scope(rows, kind):
    """H3, H4 (supervisor 2026-10-12). Lightweight has no hidden-forwarding detection by construction: n/a. AB6 (witness penalty) acts on S7, S8 only: S5, S6 n/a.
    AB7 is flat by design in M1 in detection only: its M1 is n/a and it is reported on M4 and M6 (closed loop) in vanguard_ablations_scope.csv."""
    for r in rows:
        if kind == "methods" and r.get("method") == "Lightweight":
            for k in list(r):
                if k.endswith("_M1") or k.startswith("macro_"): r[k] = "n/a (no HF detection by construction)"
        if kind == "ablations":
            if str(r.get("arm", "")).startswith("AB6"):
                for c in ("S5_M1", "S6_M1"): r[c] = "n/a (witness acts on S7, S8)"
            if str(r.get("arm", "")).startswith("AB7"):
                for c in ("S5_M1", "S6_M1", "S7_M1", "S8_M1"): r[c] = "n/a (flat by design in detection only)"
    return rows
def dr_only_at_p100(rows, pkey):
    """At p = 100 there are no benign nodes: M1 and FPR are undefined, only DR is shown (supervisor 2026-10-12, item d)."""
    for r in rows:
        if str(r.get(pkey, "")) == "100":
            for k in list(r):
                if k.endswith("_M1") or k.endswith("_FPR") or k in ("macro_M1", "macro_FPR"): r[k] = "n/a (p=100: DR only)"
    return rows
def write(name, rows):
    keys = []
    for r in rows:
        for k in r:
            if k not in keys: keys.append(k)
    with open(OUT / name, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(rows)
    print(name, len(rows), "rows")
M = [("full", "VANGUARD-HF"), ("light", "Lightweight"), ("efade", "adapted eFADE")]
rows = []
for it in (25, 50, 100):
    for p in (20, 40, 60, 80, 100):
        for r in method_row(p, lambda a, p=p, it=it: f"e1_A{a}_p{p}_i{it}", M): r["intensity_pct"] = it; rows.append(r)
write("vanguard_exp1.csv", hf_scope(dr_only_at_p100(rows, "x"), "methods"))
rows = []
for s in (10, 40, 70, 100, 130, 150): rows += method_row(s, lambda a, s=s: f"e2_v{s}_A{a}", M)
write("vanguard_exp2.csv", hf_scope(rows, "methods"))
rows = []
for n in (100, 160, 220, 280, 340, 400): rows += method_row(n, lambda a, n=n: f"e3_N{n}_A{a}", M, n_of=lambda x: x)
write("vanguard_exp3.csv", hf_scope(rows, "methods"))
rows = []
for ao in (10, 28, 46, 64, 82, 100): rows += method_row(ao / 100, lambda a, ao=ao: f"e4_aoei{ao}_A{a}", M)
write("vanguard_exp4.csv", hf_scope(rows, "methods"))
rows = []
for r in method_row("default", lambda a: f"e5_A{a}", M): rows.append(r)
write("vanguard_exp5.csv", hf_scope(rows, "methods"))
# ablations: M1 per arm and p (detection only) with the closed-loop columns of the same arm
arms = [("ab1", "AB1 no OBU stage"), ("ab4", "AB4 direct hop lookup"), ("ab6", "AB6 witness penalty off"), ("ab7", "AB7 quarantine off"), ("ab8", "AB8 single-RSU commit"),
        ("ab9", "AB9 no isolation"), ("ab10", "AB10 forged keys"), ("ab12", "AB12 legitimise")]
rows = []
for p in (20, 40, 60, 80, 100):
    full = [score(f"vg_e1_A{a}_p{p}_i100_full_do") for a in HF]
    base = dict(arm="full", p=p)
    for a, v in zip(HF, full): base[f"S{a}_M1"] = f3(v["M1"]) if v else ""
    cl = [last(f"vg_e1_A{a}_p{p}_i100_full_cl") for a in HF]
    base["contained_quar"] = sum(int(c.get("lmit_contained_quarantine_n", 0) or 0) for c in cl); base["contained_revoc"] = sum(int(c.get("lmit_contained_revocation_n", 0) or 0) for c in cl)
    base["UFCR_CP"] = f3(sum(float(cl[i].get("UFCR", "nan") or "nan") for i in (0, 2)) / 2 / 100) if cl[0] and cl[2] else ""
    rows.append(base)
    for k, lab in arms:
        r = dict(arm=lab, p=p)
        for a in HF:
            s = score(f"vg_{k}_A{a}_p{p}_do"); r[f"S{a}_M1"] = f3(s["M1"]) if s else ""
        cl = [last(f"vg_{k}_A{a}_p{p}_cl") for a in HF]
        if any(cl):
            r["contained_quar"] = sum(int(c.get("lmit_contained_quarantine_n", 0) or 0) for c in cl if c); r["contained_revoc"] = sum(int(c.get("lmit_contained_revocation_n", 0) or 0) for c in cl if c)
            u = [float(c["UFCR"]) / 100 for c in (cl[0], cl[2]) if c and c.get("UFCR") not in (None, "", "nan")]
            r["UFCR_CP"] = f3(sum(u) / len(u)) if u else ""
        rows.append(r)
write("vanguard_ablations.csv", hf_scope(dr_only_at_p100(rows, "p"), "ablations"))
# AB6 on S7, S8 with M3 (unauthorised copy rate) and M12 (witness precision / recall); AB7 on M4 and M6 (closed loop)
def ab_scope(tagf, tagab, a, mode_csv=True):
    f, b = last(tagf), last(tagab)
    return f, b
sc = []
for p in (20, 40, 60, 80, 100):
    for a in (7, 8):
        for arm, lab in (("full", "full"), ("ab6", "AB6 witness penalty off")):
            tag = f"vg_e1_A{a}_p{p}_i100_full_do" if arm == "full" else f"vg_ab6_A{a}_p{p}_do"
            c = last(tag); s_ = score(tag)
            if c and s_: sc.append(dict(table="AB6", variant=f"S{a}", p=p, arm=lab, M1=f3(s_["M1"]) if p != 100 else "n/a (p=100: DR only)", DR=f3(s_["DR"]), M3_UCR=c.get("avg_UCR", ""), M12_WAP_precision=c.get("WAP_precision", ""), M12_WAP_recall=c.get("WAP_recall", "")))
    for a in HF:
        for arm, lab in (("full", "full"), ("ab7", "AB7 quarantine off")):
            tag = f"vg_e1_A{a}_p{p}_i100_full_cl" if arm == "full" else f"vg_ab7_A{a}_p{p}_cl"
            c = last(tag)
            if c: sc.append(dict(table="AB7", variant=f"S{a}", p=p, arm=lab, M4_lat_quarantine_ms=c.get("lmit_lat_quarantine_ms", ""), M6_total_ms=c.get("m6_total_ms", "")))
write("vanguard_ablations_scope.csv", sc)
# ---- closed-loop metric table (M3 UCR, M4 containment latency, M6 total verification time, M12 witness precision/recall) with the honest quarantines beside it
def cl_metrics(tag, n=200):
    c = last(tag)
    if not c: return None
    f = glob.glob(str(RES / f"events_Attack*_{tag}.csv"))
    ev = es.parse(f[0]); NV = n
    atk = {x for (cc, x) in ev["act"] if NV <= x < NV + 64} | {x for x in ev["atk"] if x >= NV}
    vatk = {x for x in ev["atk"] if x < NV}
    qh = sum(1 for x in ev["qua"] if x < NV and x not in vatk)
    qt = sum(1 for x in ev["qua"] if x in atk or x in vatk)
    na = len(atk) + len(vatk)
    return dict(M3_UCR=c.get("avg_UCR", ""), M4_lat_quarantine_ms=c.get("lmit_lat_quarantine_ms", ""), M6_total_ms=c.get("m6_total_ms", ""),
                M12_WAP_precision=c.get("WAP_precision", ""), M12_WAP_recall=c.get("WAP_recall", ""),
                attackers=na, contained=qt, contained_pct=(f"{100.0 * qt / na:.0f}" if na else ""), honest_vehicles_quarantined=qh, honest_pct_of_200=f"{100.0 * qh / NV:.1f}")
rows = []
for it in (25, 50, 100):
    for p in (20, 40, 60, 80, 100):
        for a in HF:
            m = cl_metrics(f"vg_e1_A{a}_p{p}_i{it}_full_cl")
            if m: rows.append(dict(variant=f"S{a}", p=p, intensity_pct=it, **m))
write("vanguard_metrics_cl.csv", rows)
rows = []
for a in HF:
    m = cl_metrics(f"vg_e5_A{a}_full_cl")
    if m: rows.append(dict(variant=f"S{a}", p=40, **m))
write("vanguard_metrics_cl_exp5.csv", rows)
