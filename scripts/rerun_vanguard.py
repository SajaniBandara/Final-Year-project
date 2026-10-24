#!/usr/bin/env python3
"""rerun_vanguard.py -- the VANGUARD-HF paper (S5-S8, attacks A5-A8), seed 1, 181 s, frozen build (supervisor 2026-10-10).
Exp1 penetration {20..100} x forwarding intensity {25,50,100}% (+ benign), Exp2 speed (6 traces), Exp3 scale (nested 400-vehicle trace), Exp4 targeting axis
(10,25,75,100 %; the copy-destination d_div axis has no knob and is reported as not built), Exp5 default point (own runs). Every LRAD configuration runs in
detection-only (DO: M1/DR/FPR) and closed loop (CL: M2,M4,M5,M6,M11); adapted-eFADE is DO only. Witness runs with the paper's f=1, W=10 s (explicit flags).
HF ablations AB1,AB4,AB6,AB7,AB8,AB9,AB10,AB11,AB12 (AB2, AB3, AB5 are offline; no AB13).   usage: rerun_vanguard.py [--count] [--smoke] [--run] [--commit TAG]"""
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rerun_lib as rl

HF = (5, 6, 7, 8); CP = (5, 7)
KS = [1, 2, 3, 4]   # supervisor 2026-10-21: Exp 1 x-axis for the control-plane HF attacks A5/A7 = number of compromised controllers
P5 = [20, 40, 60, 80, 100]; INTENS = [0.25, 0.50, 1.0]; SPEEDS = [10, 40, 70, 100, 130, 150]; NS = [100, 160, 220, 280]   # MOBIGUARD audit 2026-10-24: N ends at 280   # supervisor 2026-10-17: N capped at 340
DEF_P, DEF_I = 40, 1.0
SPEED_P = 60   # supervisor 2026-10-11: Exp 2 default penetration 60 %; Exp 3 and Exp 5 stay at 40 %
# Exp 4 (full AOEI, selectivity ratio AND copy destination divergence): the spec gives four anchors (AOEI, targeting ratio, d_div/d_max) =
# (0.25, 0.10, 0.8), (0.50, 0.25, 0.5), (0.75, 0.75, 0.2), (1.0, 1.0, 0) and asks for six equally spaced AOEI values interpolated across them.
# Piecewise-linear between anchors; below the first anchor the first segment is extended and clamped to ratio >= 0.10 (the lowest targeting level in the specification; 0.05 selected zero flows and produced no attack), d_div <= 1.
ANCH = [(0.25, 0.10, 0.8), (0.50, 0.25, 0.5), (0.75, 0.75, 0.2), (1.0, 1.0, 0.0)]
def aoei_point(a):
    if a < ANCH[0][0]: seg = ANCH[:2]
    else: seg = next(ANCH[i:i + 2] for i in range(3) if ANCH[i][0] <= a <= ANCH[i + 1][0])
    (a0, r0, d0), (a1, r1, d1) = seg; t = (a - a0) / (a1 - a0)
    return round(min(1.0, max(0.10, r0 + t * (r1 - r0))), 3), round(min(1.0, max(0.0, d0 + t * (d1 - d0))), 3)
AOEI6 = [0.10, 0.28, 0.46, 0.64, 0.82, 1.0]
SHARE6 = [10, 28, 46, 64, 82, 100]   # Exp 4 panel (a): packet share in %
WIT = ["--witness_f=1", "--witness_window=10"]

def J(exp, cfg, arm, mode, attack, pct, inten=DEF_I, **kw):
    tag = f"vg_{exp}_{cfg}_{arm}_{mode}".replace(".", "p")
    extra = list(kw.pop("extra", [])) + [f"--hf_forward_intensity={inten}"]
    if arm != "efade": extra += WIT
    # Controller-compromise model (supervisor spec: "compromised automatically at p >= 33 % per the attacker allocation rule"). The ladder was set
    # only by A1 and A3, so S5/S7 runs never compromised a controller and AB8-AB12 had nothing to act on. Applied to every arm of the HF
    # control-plane variants alike, so the full arm and its ablations share one controller model. No effect on detection-only runs of the full arm.
    if mode == "do": extra += ["--enable_local_quarantine=0"]   # supervisor 2026-10-12: one setting for the whole paper -- detection-only runs hold no flow, so every arm sees the same attack
    if arm == "full" and mode == "do" and attack in (5, 6, 7, 8): extra += ["--ride_baselines=1"]      # eFADE inside the full run, scored by its own alarm bit
    if attack != 0 and "--ab_compromise_model=1" not in extra: extra += ["--ab_compromise_model=1"]      # 2026-10-12: all variants and arms, no 33 % gate
    return dict(tag=tag, paper="VANGUARD-HF", exp=exp, cfg=cfg, arm=arm, mode=mode, attack=attack, pct=pct, extra=extra, **kw)

def trio(exp, cfg, attack, pct, inten=DEF_I, **kw):
    """LRAD DO + LRAD CL + adapted-eFADE DO."""
    return [J(exp, cfg, "full", "do", attack, pct, inten, **kw), J(exp, cfg, "full", "cl", attack, pct, inten, **kw)]   # eFADE rides inside the full DO run (2026-10-12)

def jobs():
    L = []
    L += trio("e1", "benign", 0, 0)
    for p in P5:
        for a in HF:
            for it in INTENS: L += trio("e1", f"A{a}_p{p}_i{int(it*100)}", a, p, it)
    # Supervisor 2026-10-21: A5/A7 attackers are the compromised controllers' on-path RSUs (--audit_hf_cp_controllers), so p is quantised to whole
    # controllers for them; their Exp 1 curve is reported over K = 1..4 compromised controllers (as PHANTOM A1/A3). The p runs stay for the ablations.
    for K in KS:
        for a in CP: L += trio("e1", f"A{a}_K{K}", a, DEF_P, DEF_I, extra=[f"--n_compromised_controllers={K}"])
    for s in SPEEDS:
        kw = dict(speed=s, trace=f"mobility_highway_v{s}.tcl")   # MOBIGUARD audit 2026-10-24: highway traces
        L += trio("e2", f"v{s}_benign", 0, 0, **kw)
        for a in HF: L += trio("e2", f"v{s}_A{a}", a, SPEED_P, **kw)
    for n in NS:
        kw = dict(N=n, trace="mobility_urban_N400_perm.tcl")
        L += trio("e3", f"N{n}_benign", 0, 0, **kw)
        for a in HF: L += trio("e3", f"N{n}_A{a}", a, DEF_P, **kw)
    # supervisor 2026-10-22: Exp 4 in two panels. The spec's combined index moved packet share and copy distance together (confounded).
    # (a) packet share alone, copy distance at its default; (b) copy distance alone (the spec's six d_div values), share 100 %.
    for r in SHARE6:
        for a in HF: L += trio("e4s", f"share{r}_A{a}", a, DEF_P, r / 100.0)
    for ao in AOEI6:
        dd = aoei_point(ao)[1]
        for a in HF: L += trio("e4d", f"dist{int(round(dd * 1000)):03d}_A{a}", a, DEF_P, 1.0, extra=[f"--hf_copy_div={dd}"])
    for a in HF: L += trio("e5", f"A{a}", a, DEF_P)
    # ---- ablations. Full arm = the Exp1 intensity-100 runs ("A<a>_p<p>_i100"); CL full arm is its CL twin.
    def cfg1(a, p): return f"A{a}_p{p}_i100"
    def abl(name, flags, attacks, pens, modes):
        for a in attacks:
            for p in pens:
                for m in modes:
                    j = J("ab", cfg1(a, p), name, m, a, p, extra=flags); j["tag"] = f"vg_{name}_A{a}_p{p}_{m}"; j["exp"] = "ab"; j["grp"] = "e1"; L.append(j)
    abl("ab1", ["--enable_lrad_obu=0"], HF, P5, ("do", "cl"))      # CL twins added 2026-10-11 (M4, M6)
    abl("ab4", ["--ab4_hop_direct=1"], HF, P5, ("do", "cl"))      # 2026-10-11: direct policy lookup (spec), not a vacuous pass
    abl("ab6", ["--enable_witness_mechanism=0"], HF, P5, ("do",))
    abl("ab7", ["--enable_quarantine=0"], HF, P5, ("do", "cl"))
    abl("ab8", ["--ab8_single_rsu=1"], CP, P5, ("do", "cl"))
    abl("ab9", ["--ab9_no_isolation=1"], CP, [20, 40, 60, 80, 100], ("do", "cl"))      # p = 20 added: below the 33 % compromise point = full arm by construction
    abl("ab12", ["--ab12_legitimize=1"], CP, [20, 40, 60, 80, 100], ("do", "cl"))
    abl("ab10", ["--ab10_false_keys=1", "--ab_compromise_model=1"], HF, [20, 40, 60, 80, 100], ("do", "cl"))   # CL twins: M11
    # p = 0 benign anchors of every ablated arm (M1 undefined, FPR and M6 defined)
    for name, flags in (("ab1", ["--enable_lrad_obu=0"]), ("ab4", ["--ab4_hop_direct=1"]), ("ab6", ["--enable_witness_mechanism=0"]),
                        ("ab7", ["--enable_quarantine=0"]), ("ab8", ["--ab8_single_rsu=1"]), ("ab9", ["--ab9_no_isolation=1"]),
                        ("ab10", ["--ab10_false_keys=1"]), ("ab12", ["--ab12_legitimize=1"])):
        for m in ("do", "cl"):
            j = J("ab", "benign", name, m, 0, 0, extra=flags); j["tag"] = f"vg_{name}_benign_{m}"; j["exp"] = "ab"; j["grp"] = "e1"; L.append(j)
    for rot in (1, 0):
        for a in (5, 6, 7, 8):
            for p in (40, 100):
                j = J("ab", cfg1(a, p), f"ab11rot{rot}", "cl", a, p, extra=["--ab11_reuse_probe=1", f"--enable_key_rotation={rot}"])
                j["tag"] = f"vg_ab11rot{rot}_A{a}_p{p}_cl"; j["exp"] = "ab"; j["grp"] = "e1"; L.append(j)
    # ---- Lightweight VANGUARD-HF: HMAC only, no active HF detection. One detection-only twin per full-arm detection-only run of Exp 1-5.
    for j in [x for x in L if x["arm"] == "full" and x["mode"] == "do" and x["exp"] in ("e1", "e2", "e3", "e4s", "e4d", "e5")]:
        k = dict(j); k["arm"] = "light"; k["tag"] = j["tag"].replace("_full_do", "_light_do"); k["extra"] = [x for x in j["extra"] if x != "--ride_baselines=1"] + ["--lightweight_mode=1"]
        L.append(k)
    return L

def main():
    ap = argparse.ArgumentParser(description=__doc__); ap.add_argument("--count", action="store_true"); ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--run", action="store_true"); ap.add_argument("--commit", default=None); ap.add_argument("--workers", type=int, default=12); a = ap.parse_args(); L = jobs()
    tags = [j["tag"] for j in L]; assert len(tags) == len(set(tags)), "duplicate tags"
    rl.save_manifest(L, Path(__file__).resolve().parent.parent / "docs" / "vanguard_hf" / "vanguard_manifest.json")
    if a.count:
        from collections import Counter
        print("VANGUARD-HF jobs:", len(L), dict(Counter(j["exp"] for j in L)), dict(Counter(j["mode"] for j in L)), dict(Counter(j["arm"] for j in L))); return
    if a.smoke:
        sm = [j for j in L if j["tag"] == "vg_e5_A7_full_do"]; rl.run_jobs(sm, a.commit, workers=1); return
    if a.run: rl.run_jobs(L, a.commit, workers=a.workers)
if __name__ == "__main__": main()
