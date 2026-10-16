#!/usr/bin/env python3
"""run_smoke_build1.py <commit> [workers]: Build 1 smoke (supervisor 2026-10-16), seeds 2 and 3, 181 s, nothing on seed 1.
A5-A8 p40 DO and CL (LSTM off until the retrain, plus LSTM on with the old model for reference), legacy-flag 'before' twins (--audit_no_oracle=0 --hf_confirm_k=1 --audit_metric_fix=0),
A5 p100 CL, NEXUS N = 100 CL A5 and A6, AB1 and AB6 at p40, AB4 / AB8 / AB12 at A1 and A3 p40 CL, M11 scaling (A1 CL p20, p60, p100)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl, rerun_phantom as ph, rerun_vanguard as vg, rerun_nexus as nx
HF = (5, 6, 7, 8); SEEDS = (2, 3)
OFF = ["--enable_lstm_inference=0", "--enable_lstm_cls=0"]; LEG = ["--audit_no_oracle=0", "--hf_confirm_k=1", "--audit_metric_fix=0", "--ufcr_per_rsu=0"]
def S(j, s, tag): j["seed"] = s; j["tag"] = tag; return j
def jobs():
    L = []
    for s in SEEDS:
        for a in HF:
            for m in ("do", "cl"):
                L.append(S(vg.J("sm1", f"A{a}_p40", "full", m, a, 40, extra=OFF), s, f"vg_sm1_A{a}_p40_s{s}_off_{m}"))
                L.append(S(vg.J("sm1", f"A{a}_p40", "full", m, a, 40, extra=OFF + LEG), s, f"vg_sm1_A{a}_p40_s{s}_before_{m}"))
            L.append(S(vg.J("sm1", f"A{a}_p40", "full", "do", a, 40), s, f"vg_sm1_A{a}_p40_s{s}_lstmold_do"))
            for m in ("do", "cl"):
                L.append(S(vg.J("sm1", f"A{a}_p40", "ab1", m, a, 40, extra=OFF + ["--enable_lrad_obu=0"]), s, f"vg_sm1_A{a}_p40_s{s}_ab1_{m}"))
        for a in (7, 8):
            L.append(S(vg.J("sm1", f"A{a}_p40", "ab6", "do", a, 40, extra=OFF + ["--enable_witness_mechanism=0"]), s, f"vg_sm1_A{a}_p40_s{s}_ab6_do"))
        L.append(S(vg.J("sm1", "A5_p100", "full", "cl", 5, 100, extra=OFF), s, f"vg_sm1_A5_p100_s{s}_off_cl"))
        for a in (5, 6):
            L.append(S(nx.J("sm1", f"A{a}_N100_s{s}", "full", "cl", a, 40, 100, extra=OFF), s, f"nx_sm1_A{a}_N100_s{s}_off_cl"))
        for a in (1, 3):
            L.append(S(ph.J("sm1", f"A{a}_p40", "full", "cl", a, 40), s, f"ph_sm1_A{a}_p40_s{s}_full_cl"))
            for ab, fl in (("ab4", ["--ab4_direct_compare=1"]), ("ab8", ["--ab8_single_rsu=1"]), ("ab12", ["--ab12_legitimize=1"])):
                L.append(S(ph.J("sm1", f"A{a}_p40", ab, "cl", a, 40, extra=fl), s, f"ph_sm1_A{a}_p40_s{s}_{ab}_cl"))
    for p in (20, 60, 100):
        L.append(S(ph.J("sm1", f"A1_p{p}", "full", "cl", 1, p), 2, f"ph_sm1_A1_p{p}_s2_full_cl"))
    assert len({j["tag"] for j in L}) == len(L); return L
if __name__ == "__main__":
    L = jobs()
    if "--hf-only" in sys.argv:      # re-run after the hop-history revision: every HF / NEXUS job that uses the new inputs (not the legacy 'before' twins, the old-LSTM twins or PHANTOM)
        sys.argv.remove("--hf-only"); L = [j for j in L if j["tag"][:3] in ("vg_", "nx_") and any(k in j["tag"] for k in ("_off_", "_ab1_", "_ab6_"))]
    print(len(L), "jobs", flush=True)
    rl.save_manifest(L, Path(__file__).resolve().parent.parent / "docs" / "smoke_build1_manifest.json")
    rl.run_jobs(L, sys.argv[1], workers=int(sys.argv[2]) if len(sys.argv) > 2 else 20)
    print("SMOKE ALL DONE", flush=True)
