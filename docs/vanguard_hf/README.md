# VANGUARD-HF (hidden forwarding, S5-S8): where everything is

| What | File |
|---|---|
| Paper source | `vanguard_hf.tex` (was `docs/Vanguard hf.tex`; figures are found through `\graphicspath{{figures/}{figures/pictures/}}`) |
| Audit page (paper says / code does / same or different) | `AUDIT_VANGUARD_HF.md` |
| Result tables (M1 per variant, macro M1/DR/FPR; full, Lightweight, adapted eFADE) | `vanguard_exp1.csv` (p x intensity), `vanguard_exp2.csv` (speed, p = 60 %), `vanguard_exp3.csv` (N), `vanguard_exp4.csv` (AOEI), `vanguard_exp5.csv` (default point) |
| Ablations AB1, AB4, AB6-AB10, AB12 (M1 per variant, containment counts, UFCR) | `vanguard_ablations.csv`; AB2, AB3, AB5 offline: `../AB_OFFLINE_2026-10-11.md` |
| Figures (png and pdf) | `figures/vanguard_exp1_intensity{25,50,100}`, `vanguard_exp2_speed`, `vanguard_exp3_scale`, `vanguard_exp4_aoei`, `vanguard_ablations_p40` |
| End-of-paper report: failed assertions, ablated-beats-full, flat series | `vanguard_report.md` (explanations in `vanguard_explanations.json`; raw and earlier versions `vanguard_report_raw.md`, `vanguard_report_final.md`) |
| Job manifest (868 runs; tags 9953b68, 39f3057, 49ada58, 37e3589, af57ce3) | `vanguard_manifest.json` |
| Older 60 s pre-freeze Exp 2/3 outputs (not valid for quoting) | `legacy_60s_exp23/` |
| Status, decisions, history | `../PACKAGE_2026-10-11.md`, `../INSTRUCTIONS_README.md` |

Code: `scripts/rerun_vanguard.py` (runner), `scripts/vanguard_report_tables.py` (tables), `scripts/plot_vanguard_hf.py` (figures), `scripts/rerun_report.py vanguard <tags>` (assertions).
Simulator switches: `--hf_forward_intensity`, `--hf_copy_div`, `--ab4_hop_direct`, `--ab_compromise_model`, `--hf_ctrl_penalty_per_copy`, `--witness_f/--witness_window`, `--lightweight_mode`.
The article's earlier drawings (Figure_1-4_Final.eps, Hidden Forwarding Attack Versions1.png) are not in this repository; put them in `figures/` and the source compiles.
