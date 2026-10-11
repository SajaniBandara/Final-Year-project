#!/usr/bin/env python3
"""build_supervisor_md.py -- one self-contained markdown for the supervisor: status, decisions, baseline rows, per-paper tables (from the committed CSVs) and the four
audit pages verbatim. Output docs/SUPERVISOR_PACKAGE_2026-10-11.md."""
import csv, re
from pathlib import Path
D = Path(__file__).resolve().parent.parent / "docs"
def rd(p): return list(csv.DictReader(open(D / p)))
def f(x, n=3):
    try: return f"{float(x):.{n}f}"
    except (TypeError, ValueError): return "n/a" if x in ("", None) else str(x)
def md(header, rows):
    return "\n".join(["| " + " | ".join(header) + " |", "|" + "|".join(["---"] * len(header)) + "|"] + ["| " + " | ".join(r) + " |" for r in rows]) + "\n"
def audit(path, label):
    t = (D / path).read_text()
    t = re.sub(r"^(#+) ", lambda m: "#" * (len(m.group(1)) + 2) + " ", t, flags=re.M)      # demote headings under the paper's section
    return t.replace("Written for: the supervisor.", "").strip() + "\n"
out = []
A = out.append
A("# Package for the supervisor, 2026-10-11\n")
A("Everything in one file: status, decisions, rows where a baseline beats us, each paper's tables, each paper's audit page, the offline ablations and the Manhattan note. "
  "Seed 1, 181 s, event-based scoring (M1 / DR / FPR from detection-only runs). Source files and figures are listed at the end.\n")
A("## 1. Status\n")
A(md(["Paper", "Runs", "Failed assertions", "Ablated beats full beyond CI", "Flat series"], [
 ["PHANTOM", "723", "40 of 9,111, all 'same TP+FN' pairs, explained", "7 points, all AB1 (OBU stage false alarms)", "none"],
 ["VANGUARD-HF", "868", "120 of 10,962, none open", "AB1 at A7 p20/p80; AB6 at A7 p20/p40 (witness alarms on RSUs that never act)", "none"],
 ["Hydra", "164", "n/a (no defence, no ablation)", "n/a", "n/a"],
 ["NEXUS", "591", "30 of 7,250, all 'same TP+FN' pairs, explained", "none", "none"]]))
A("Fixes asked for: (1) speed assertion = window average, done; (2) AB7 asserts quarantine-contained = 0, done; (3) S4 blame above the benign p99 and never a blocked vehicle, closed loop A3/A4 seeds 2,3 honest quarantined 0.0-3.6 %, T_min 0.30 kept; "
  "(4) classification head with per-RSU benign quantile, pooled MCC on seeds 2,3 head 0.429 vs bar 0.272, SFTO theta 0.59 -> 0.56, retagged; (5) S1 untouched; (6) no N = 200.\n")
A("## 2. Decisions needed\n")
A("1. The hop-proof penalty inside D_RSU inflates honest quarantines (27-35 % of vehicles in A5/A6 closed loop) but is also what contains A4 (26/44 -> 0 without it). Build an explicit D_RSU penalty, or accept?\n"
  "2. Controller compromise point: the instruction says p >= 33 %, the paper's table 1/2/3/4 controllers at <33, >=33, >=66, 100. Which defines AB9, AB10, AB12?\n"
  "3. Local forwarding suspension (eq:local_quarantine) is off in all runs; effect small (full-arm M1 0.735 -> 0.725 on seeds 2,3). Turn on (full rerun) or leave?\n"
  "4. Manhattan: head thresholds recalibrated on benign Manhattan runs (the frozen Los Angeles ones gave FPR 0.168). Also recalibrate S1, TAP and SFTO there?\n"
  "5. NEXUS and Hydra are separate runs pooled (ruling of 2026-10-08); the restated text says 'simultaneously active'. Confirm.\n"
  "6. OK to publish eFADE (M1 about 0.03 in this simulator; refreshing its path is worse) and Hydra 'both' (0.01-0.02 below compromise only) as found?\n"
  "7. Accept the simplified training scheme for the offline ablations (level 0.37 vs 0.429 tuned; only differences between arms are read)?\n")
A("## 3. Rows where a baseline beats us\n")
rows = []
for r in rd("phantom_exp23/current_rerun/phantom_exp5.csv"):
    rows.append([r["variant"], f(r["full_M1"]) + " / " + f(r["full_DR"]) + " / " + f(r["full_FPR"]), r["baseline"] + " " + f(r["base_M1"]) + " / " + f(r["base_DR"]) + " / " + f(r["base_FPR"]),
                 f(r["light_M1"]) + " / " + f(r["light_DR"]) + " / " + f(r["light_FPR"])])
A("PHANTOM Exp 5, p = 40, detection only (M1 / DR / FPR):\n")
A(md(["Variant", "PHANTOM", "Baseline (TAP for S1-S2, SFTO for S3-S4)", "Lightweight"], rows))
A("TAP beats PHANTOM on S1 (0.875 vs 0.729); SFTO ties on S3. PHANTOM has the higher DR throughout; its M1 on S1 is limited by S1 false alarms (FPR 0.050 vs 0.011). "
  "On Manhattan (NEXUS N1) TAP also leads on S1 (0.81-0.91 vs 0.37-0.66) and S2 (0.77-0.81 vs 0.60-0.79). No baseline was tuned.\n")
A("## 4. PHANTOM\n")
A("### Tables\n")
e2 = rd("phantom_exp23/current_rerun/phantom_exp2.csv")
A("Exp 2, speed, p = 60 % (M1 of PHANTOM / baseline / Lightweight):\n")
rows = []
for s in (10, 40, 70, 100, 130, 150):
    rr = [r for r in e2 if r["speed_kmh"] == str(s)]
    rows.append([str(s)] + [f(next(r["full_M1"] for r in rr if r["variant"] == f"S{a}")) + " / " + f(next(r["base_M1"] for r in rr if r["variant"] == f"S{a}")) + " / " + f(next(r["light_M1"] for r in rr if r["variant"] == f"S{a}")) for a in (1, 2, 3, 4)])
A(md(["km/h", "S1", "S2", "S3", "S4"], rows))
A("Exp 1, penetration (delay 100 ms for S1, S2), M1 of PHANTOM / baseline:\n")
e1 = rd("phantom_exp23/current_rerun/phantom_exp1.csv"); rows = []
for p in (20, 40, 60, 80, 100):
    rows.append([str(p)] + [f(next(r["full_M1"] for r in e1 if r["variant"] == f"S{a}" and r["p"] == str(p) and r["delay_ms"] in ("", "100"))) + " / " +
                            f(next(r["base_M1"] for r in e1 if r["variant"] == f"S{a}" and r["p"] == str(p) and r["delay_ms"] in ("", "100"))) for a in (1, 2, 3, 4)])
A(md(["p (%)", "S1", "S2", "S3", "S4"], rows))
A("Exp 3 (scale) and Exp 4 (AOEI), AB13 and the ablations are in `phantom_exp23/current_rerun/*.csv`; AB13 summary: the mobility-adjusted threshold helps only at 10 km/h (18 and 21 ms: DR 0.745 vs 0.392 and 0.754 vs 0.422); "
  "at 60 km/h, where the static cutoff 24.578 ms was calibrated, they are equal; at >= 130 km/h the static cutoff is equal or better for 18 ms.\n")
A(audit("phantom_exp23/audit/AUDIT_PHANTOM.md", "PHANTOM"))
A("## 5. VANGUARD-HF\n")
A("### Tables\n")
def macro(path, key, xs, extra=None):
    rows = []
    r_all = rd(path)
    for x in xs:
        cells = [str(x)]
        for m in ("VANGUARD-HF", "Lightweight", "adapted eFADE"):
            r = next((r for r in r_all if r["method"] == m and r["x"] == str(x) and (extra is None or r.get("intensity_pct") == extra)), None)
            cells.append(f(r["macro_M1"]) + f" (DR {f(r['macro_DR'])}, FPR {f(r['macro_FPR'])})" if r else "n/a")
        rows.append(cells)
    return md([key, "VANGUARD-HF", "Lightweight", "adapted eFADE"], rows)
A("Exp 1, forwarding intensity 100 %, macro M1 over S5-S8:\n"); A(macro("vanguard_hf/vanguard_exp1.csv", "p (%)", [20, 40, 60, 80, 100], "100"))
A("Exp 2, speed, p = 60 %:\n"); A(macro("vanguard_hf/vanguard_exp2.csv", "km/h", [10, 40, 70, 100, 130, 150]))
A("Exp 3, vehicles, p = 40 %:\n"); A(macro("vanguard_hf/vanguard_exp3.csv", "N", [100, 160, 220, 280, 340, 400]))
A("Exp 4, AOEI (selectivity and copy-destination divergence):\n"); A(macro("vanguard_hf/vanguard_exp4.csv", "AOEI", ["0.1", "0.28", "0.46", "0.64", "0.82", "1.0"]))
r5 = rd("vanguard_hf/vanguard_exp5.csv")
A("Exp 5, default point (M1 per variant):\n")
A(md(["Method", "S5", "S6", "S7", "S8", "macro M1", "macro DR", "macro FPR"], [[r["method"], f(r["S5_M1"]), f(r["S6_M1"]), f(r["S7_M1"]), f(r["S8_M1"]), f(r["macro_M1"]), f(r["macro_DR"]), f(r["macro_FPR"])] for r in r5]))
ab = [r for r in rd("vanguard_hf/vanguard_ablations.csv") if r["p"] == "40"]
A("Ablations at p = 40 (detection-only M1 per variant; closed-loop containment counts and UFCR):\n")
A(md(["Arm", "S5", "S6", "S7", "S8", "contained by quarantine", "by revocation", "UFCR (CP variants)"],
     [[r["arm"], f(r["S5_M1"]), f(r["S6_M1"]), f(r["S7_M1"]), f(r["S8_M1"]), r.get("contained_quar", ""), r.get("contained_revoc", ""), f(r.get("UFCR_CP", ""))] for r in ab]))
A(audit("vanguard_hf/AUDIT_VANGUARD_HF.md", "VANGUARD-HF"))
A("## 6. Hydra\n")
A("### Table\n")
hb = rd("hydra/hydra_breach.csv")
A("Pooled breach rate (macro mean of the eight variants), no defence:\n")
A(md(["p (%)", "neither", "mobility only", "compromise only", "both"],
     [[str(p)] + [f(next(r["pooled_macro"] for r in hb if r["config"] == c and r["p"] == str(p))) for c in ("neither", "mobility", "compromise", "both")] for p in (20, 40, 60, 80, 100)]))
A("Per variant at p = 60 %:\n")
A(md(["Configuration"] + [f"S{a}" for a in range(1, 9)],
     [[c] + [f(next(r[f"A{a}"] for r in hb if r["config"] == c and r["p"] == "60")) for a in range(1, 9)] for c in ("neither", "mobility", "compromise", "both")]))
A(audit("hydra/AUDIT_HYDRA.md", "Hydra"))
A("## 7. NEXUS\n")
A("### Tables\n")
n1 = rd("nexus/nexus_n1.csv"); names = {"full": "NEXUS", "light": "Lightweight", "tap": "TAP", "sfto": "SFTO-Guard", "efade": "eFADE"}
A("N1, macro M1 over the eight variants (DR / FPR for NEXUS):\n")
A(md(["p (%)"] + list(names.values()), [[str(p)] + [(f(r["macro_M1"]) + (f" (DR {f(r['macro_DR'])}, FPR {f(r['macro_FPR'])})" if k == "full" else "")) for k in names for r in [next(x for x in n1 if x["x"] == str(p) and x["method"] == k)]] for p in (20, 40, 60, 80, 100)]))
n2 = rd("nexus/nexus_n2.csv")
A("N2, vehicles, p = 40 %, macro M1:\n")
A(md(["N", "NEXUS", "Lightweight", "TAP"], [[str(n)] + [f(next(x["macro_M1"] for x in n2 if x["x"] == str(n) and x["method"] == k)) for k in ("full", "light", "tap")] for n in (100, 160, 220, 280, 340, 400)]))
n3 = rd("nexus/nexus_n3.csv")
A("N3, layer ablation, macro M1:\n")
A(md(["p (%)", "Full NEXUS", "No-Crypto", "No-LSTM", "No-ZeroTrust"], [[str(p)] + [f(next(x["macro_M1"] for x in n3 if x["x"] == str(p) and x["method"] == k)) for k in ("full", "nocrypto", "nolstm", "nozerotrust")] for p in (20, 40, 60, 80, 100)]))
A("No-Crypto equals Full because the substitute keeps the same signals (cost: 31,985 timestamps and 141,749 next hops exposed in A5 p40). No-ZeroTrust keeps M1 but breaks M11: UFCR 100 -> 0, failover events 2 -> 0, "
  "179 of 179 FlowMods legitimised, 70,330 forged proofs accepted (A5 p40).\n")
A(audit("nexus/AUDIT_NEXUS.md", "NEXUS"))
A("## 8. Offline ablations on the final detector (AB2, AB3, AB5)\n")
A((D / "AB_OFFLINE_2026-10-11.md").read_text().split("\n", 1)[1].replace("Written for: the supervisor. ", "").strip() + "\n")
A("## 9. Manhattan extract\n")
A((D / "nexus" / "MANHATTAN_TRACE_2026-10-11.md").read_text().split("\n", 1)[1].replace("Written for: the supervisor", "").strip() + "\n")
A("## 10. Where the files are\n")
A("PHANTOM `docs/phantom_exp23/`, VANGUARD-HF `docs/vanguard_hf/`, Hydra `docs/hydra/`, NEXUS `docs/nexus/` (each with a README, tables, figures, audit page, report and manifest); "
  "decisions history `docs/INSTRUCTIONS_README.md`; code-versus-specification check `docs/EXPERIMENT_VERIFICATION_v2_2026-10-11.md`.\n")
(D / "SUPERVISOR_PACKAGE_2026-10-11.md").write_text("\n".join(out))
print("written", sum(len(x) for x in out) // 1000, "k chars")
