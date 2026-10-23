#!/usr/bin/env python3
"""run_smoke_final.py <commit> [workers] [--count]: the smoke on the audit branch (audit-fixes-2026-10), seeds 2 and 3, 181 s, nothing on seed 1 (supervisor 2026-10-18).
The cells are taken from the REAL campaign job lists of the four branch runners (rerun_phantom / rerun_vanguard / rerun_nexus / rerun_hydra, which already encode the 2026-10-18 decisions:
delays 55/100/200 ms, K = 1..4 for A1/A3, N <= 340, six speeds, six evidence levels, Hydra K and p sweeps). Every one of the 32 experiments is exercised (PHANTOM Exp1-5 + AB1,4,7-13;
VANGUARD-HF Exp1-5 + AB1,4,6-12; NEXUS N1-N3; Hydra), each detector family (delay A1/A2, flow table A3/A4, hidden forwarding A5-A8) and both modes; sweeps keep their end points.
A missing tag is an error. Tags <campaign tag>_smk_s<seed>."""
import collections, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl, rerun_phantom as ph, rerun_vanguard as vg, rerun_nexus as nx, rerun_hydra as hy
REPO = Path(__file__).resolve().parent.parent
SEEDS = (2, 3)
def cells():
    T = []
    # ---- PHANTOM
    for m in ("do", "cl"):
        for a in (1, 2): T.append(f"ph_e1_A{a}_p40_d100_full_{m}")
        for a in (3, 4): T.append(f"ph_e1_A{a}_p40_full_{m}")
    for a in (1, 3): T += [f"ph_e1_A{a}_p40_d100_light_do" if a == 1 else "ph_e1_A3_p40_light_do"]
    T += ["ph_e1_A1_K1_d100_full_do", "ph_e1_A1_K4_d100_full_do", "ph_e1_A1_K4_d100_full_cl", "ph_e1_A3_K1_full_do", "ph_e1_A3_K4_full_do", "ph_e1_A3_K4_full_cl"]
    for a in (1, 3): T += [f"ph_e2_v10_A{a}_full_do", f"ph_e2_v150_A{a}_full_do", f"ph_e3_N100_A{a}_full_do", f"ph_e3_N340_A{a}_full_do", f"ph_e5_A{a}_full_do", f"ph_e5_A{a}_full_cl"]
    T += ["ph_e2_v150_A1_full_cl", "ph_e3_N340_A1_full_cl", "ph_e4_r0p1_A1_full_do", "ph_e4_r1p0_A1_full_do", "ph_e4_A3_full_do", "ph_e2_v10_A2_full_do", "ph_e3_N340_A4_full_do", "ph_e4_A4_full_do"]
    T += ["ph_ab1_A1_p40_do", "ph_ab1_A1_p40_cl", "ph_ab1_A2_p40_do", "ph_ab4_A2_p40_do", "ph_ab4_A2_p40_cl",
          "ph_ab7_A1_p40_cl", "ph_ab7_A3_p40_cl", "ph_ab8_A1_p40_cl", "ph_ab8_A3_p40_cl", "ph_ab9_A1_p40_cl", "ph_ab9_A3_p40_cl", "ph_ab10_A1_p40_cl", "ph_ab10_A2_p40_cl",
          "ph_ab11rot0_A1_p40_cl", "ph_ab11rot1_A1_p40_cl", "ph_ab12_A1_p40_cl", "ph_ab12_A3_p40_cl", "ph_ab13_v60_d21_adaptive_do", "ph_ab13_v60_d21_static_do", "ph_ab13_v10_d21_adaptive_do", "ph_ab13_v10_d21_static_do"]
    # ---- VANGUARD-HF
    for m in ("do", "cl"):
        for a in (5, 6, 7, 8): T.append(f"vg_e1_A{a}_p40_i100_full_{m}")
    for a in (5, 6): T += [f"vg_e2_v10_A{a}_full_do", f"vg_e2_v150_A{a}_full_do", f"vg_e3_N100_A{a}_full_do", f"vg_e3_N340_A{a}_full_do"]
    T += ["vg_e2_v150_A5_full_cl", "vg_e3_N340_A5_full_cl", "vg_e5_A5_full_do", "vg_e5_A5_full_cl", "vg_e5_A7_full_do", "vg_e5_A7_full_cl", "vg_e1_A6_p40_i100_light_do"]
    T += ["vg_ab1_A5_p40_do", "vg_ab1_A5_p40_cl", "vg_ab1_A7_p40_do", "vg_ab1_A7_p40_cl", "vg_ab4_A5_p40_do", "vg_ab4_A6_p40_do", "vg_ab6_A7_p40_do", "vg_ab6_A8_p40_do",
          "vg_ab7_A5_p40_cl", "vg_ab8_A5_p40_cl", "vg_ab9_A5_p40_cl", "vg_ab10_A5_p40_cl", "vg_ab11rot0_A5_p40_cl", "vg_ab11rot1_A5_p40_cl", "vg_ab12_A5_p40_cl"]
    # supervisor 2026-10-21: AB7 (quarantine off) is judged on the vehicle attacks, where quarantine is the only containment path (controller attacks are
    # contained by revocation, so AB7 is flat there by design); A5/A7 Exp 1 is reported over K = 1..4 compromised controllers (end points here)
    T += ["ph_ab7_A2_p40_cl", "ph_ab7_A4_p40_cl", "vg_ab7_A6_p40_cl", "vg_ab7_A8_p40_cl"]
    for a in (5, 7): T += [f"vg_e1_A{a}_K1_full_do", f"vg_e1_A{a}_K4_full_do", f"vg_e1_A{a}_K4_full_cl"]
    # supervisor 2026-10-22: full curves for the sweeps the end points could not judge (design checked: the axis reaches the attack in each)
    for v in (10, 40, 70, 100, 130, 150): T += [f"ph_e2_v{v}_A1_full_do", f"ph_e2_v{v}_A2_full_do"]
    # supervisor 2026-10-22: Exp 4 two panels -- packet share alone and copy distance alone (A5, A6)
    for a in (5, 6): T += [f"vg_e4s_share{r}_A{a}_full_do" for r in (10, 28, 46, 64, 82, 100)] + [f"vg_e4d_dist{d:03d}_A{a}_full_do" for d in (980, 764, 548, 332, 144, 0)]
    for n in (100, 160, 220, 280, 340): T += [f"vg_e3_N{n}_A6_full_do", f"nx_n2_N{n}_A1_full_do"]
    for v in (10, 40, 70, 100, 130, 150): T += [f"vg_e2_v{v}_A{a}_full_do" for a in (5, 6, 7, 8)]   # supervisor 2026-10-22: VANGUARD Exp 2 active vs passive split
    # ---- NEXUS
    for a in range(1, 9): T.append(f"nx_n1_A{a}_p40_full_do")
    for a in (1, 3, 5, 7): T.append(f"nx_n1_A{a}_p40_full_cl")
    T += ["nx_n1_A1_p40_light_do", "nx_n1_A3_p40_light_do"]
    for a in (1, 5): T += [f"nx_n2_N100_A{a}_full_do", f"nx_n2_N340_A{a}_full_do"]
    for lay in ("nolstm", "nocrypto", "nozerotrust"):
        for a in (3, 6): T.append(f"nx_n3_{lay}_A{a}_p40_{lay}_do")
    # supervisor 2026-10-22: No-LSTM is judged where the LSTM contributes (flooding A4 and hidden forwarding A6)
    T.append("nx_n3_nolstm_A4_p40_nolstm_do")
    T += ["nx_n3_nozerotrust_A1_p40_nozerotrust_cl", "nx_n3_nocrypto_A1_p40_nocrypto_cl", "nx_n3_nolstm_A5_p40_nolstm_cl"]
    # ---- Hydra
    for cfg in ("neither", "mobility", "compromise", "both"):
        T += [f"hy_{cfg}_benign", f"hy_{cfg}_A1_K1", f"hy_{cfg}_A1_K4", f"hy_{cfg}_A3_K4", f"hy_{cfg}_A2_p30", f"hy_{cfg}_A6_p30"]
    return T
def jobs():
    pool = {}
    for mod in (ph, vg, nx, hy):
        for j in mod.jobs(): pool[j["tag"]] = j
    miss = [t for t in cells() if t not in pool]
    if miss: raise SystemExit(f"{len(miss)} smoke cells are not in the branch job lists: {miss[:12]}")
    seen = set(); base = [pool[t] for t in cells() if not (t in seen or seen.add(t))]
    out = []
    for s in SEEDS:
        for j in base:
            k = dict(j); k["seed"] = s; k["tag"] = j["tag"] + f"_smk_s{s}"; out.append(k)
    return out
if __name__ == "__main__":
    L = jobs(); print(len(L), "jobs (", len(L) // len(SEEDS), "cells x", len(SEEDS), "seeds );", dict(collections.Counter(j["paper"] for j in L)), flush=True)
    if "--count" in sys.argv: sys.exit()
    rl.save_manifest(L, REPO / "docs" / "smoke_final_manifest.json")
    rl.run_jobs(L, sys.argv[1], workers=int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 16)
    print("SMOKE ALL DONE", flush=True)
