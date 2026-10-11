# NEXUS (IEEE Transactions article): where everything is

| What | File |
|---|---|
| Paper source | `ieee_selective_nexus.tex` (was `docs/ieee selective.tex`; figures are found through `\graphicspath{{../}{../pictures/}}`) |
| Audit page (paper says / code does / same or different) | `AUDIT_NEXUS.md` |
| N1 (penetration), N2 (vehicle count), N3 (layer ablation) tables | `nexus_n1.csv`, `nexus_n2.csv`, `nexus_n3.csv` |
| End-of-paper report: failed assertions, ablated-beats-full, flat series | `nexus_report.md` (explanations in `nexus_explanations.json`) |
| Job manifest (591 runs, tag af57ce3) | `nexus_manifest.json` |
| Figures (png and pdf): N1 macro M1 vs p, N2 vs vehicles, N3 layer ablation, N3 per variant | `figures/nexus_n1_macro_m1.*`, `figures/nexus_n2_vehicles.*`, `figures/nexus_n3_layers.*`, `figures/nexus_n3_by_variant.*` |
| Manhattan extract and trace description (also used by Hydra) | `MANHATTAN_TRACE_2026-10-11.md` |
| Status, decisions, history | `../PACKAGE_2026-10-11.md`, `../INSTRUCTIONS_README.md` |

Code: `scripts/rerun_nexus.py` (runner), `scripts/nexus_report.py` (tables), `scripts/rerun_report.py nexus af57ce3` (assertion report), `scripts/calibrate_manhattan.py`,
`scripts/feature_p99.py`, `scripts/plot_hydra_nexus.py` (figures); simulator switches `--nocrypto_mode`, `--nolstm_mode`, `--feature_p99_file`, `--cls_theta_file`, `--lightweight_mode`.
Design: each of the eight variants is a separate run, pooled (macro MCC over the eight plus per variant); an out-of-scope baseline scores zero detection.

Note: the article's earlier drawings and photos (selective_time_delay.png, Hidden Forwarding Attack Versions1.png, Figure_1-4_Final.eps, pictures/orcid.png, pictures/Nilmantha) are not in this repository; put them in `figures/` (photos in `figures/pictures/`) and the source compiles.
