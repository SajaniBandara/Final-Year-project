# PHANTOM (selective time delay, S1-S4): where everything is

This folder keeps its original name. The files that were outside it are now in the sub-folders below; nothing that the paper already includes was moved.

| What | Where |
|---|---|
| Paper source (updated) | `paper/phantom_updated.tex` (was `docs/phantom_updated.tex`; `\graphicspath{{../../}{../}{../current_rerun/figures/}}` keeps the existing `phantom_exp23/...` figure paths working) |
| Older paper draft | `paper/older/phantom.tex` |
| Audit page (paper says / code does / same or different) | `audit/AUDIT_PHANTOM.md` |
| End-of-paper report: failed assertions, ablated-beats-full, flat series | `rerun/phantom_report.md` (explanations `rerun/phantom_explanations.json`; `phantom_report_raw.md`, `phantom_report_final.md` earlier versions) |
| Job manifest of the rerun (723 jobs; tags 9953b68, 39f3057, 49ada58, 37e3589) | `rerun/phantom_manifest.json` |
| **Current results (2026-10-11 rerun)**: tables | `current_rerun/phantom_exp1.csv` .. `phantom_exp5.csv`, `phantom_ablations.csv`, `phantom_ab13.csv` |
| **Current results**: figures (png and pdf) | `current_rerun/figures/phantom_exp1_penetration`, `phantom_exp2_speed`, `phantom_exp3_scale`, `phantom_exp4_aoei`, `phantom_ab13_threshold`, `phantom_ablations_p40` |
| Offline AB2, AB3, AB5 on the head | `../AB_OFFLINE_2026-10-11.md` |
| Figures and score tables the paper currently includes (4-8 October, pre-freeze scoring: not the rerun numbers) | the files in this folder (`ab*.png`, `exp*.png/pdf`, `*_scores.csv`, `draft_180s/`) |
| Older figures and results from before this folder was organised | `older_figures/`, `older_results/` (not valid for quoting) |
| Status, decisions, history | `../PACKAGE_2026-10-11.md`, `../INSTRUCTIONS_README.md` |

Code: `scripts/rerun_phantom.py` (runner), `scripts/phantom_report_tables.py` (tables), `scripts/plot_phantom_current.py` (figures), `scripts/rerun_report.py phantom <tags>` (assertions).
Reading notes: M1 is undefined at p = 100 % (no benign RSU in some variants), so read DR there; S1/S2 baseline = TAP, S3/S4 baseline = SFTO (scored on its own alarm bit),
Lightweight = OBU engine only. The paper's figures still show the pre-freeze numbers until the text is updated from `current_rerun/`.
