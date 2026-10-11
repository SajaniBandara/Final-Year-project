# NEXUS (IEEE Transactions article): where everything is

| What | File |
|---|---|
| Paper source | `ieee_selective_nexus.tex` (was `docs/ieee selective.tex`; figures are found through `\graphicspath{{../}{../pictures/}}`) |
| Audit page (paper says / code does / same or different) | `AUDIT_NEXUS.md` |
| N1 (penetration), N2 (vehicle count), N3 (layer ablation) tables | `nexus_n1.csv`, `nexus_n2.csv`, `nexus_n3.csv` |
| End-of-paper report: failed assertions, ablated-beats-full, flat series | `nexus_report.md` (explanations in `nexus_explanations.json`) |
| Job manifest (591 runs, tag af57ce3) | `nexus_manifest.json` |
| Manhattan extract and trace description (also used by Hydra) | `MANHATTAN_TRACE_2026-10-11.md` |
| Status, decisions, history | `../PACKAGE_2026-10-11.md`, `../INSTRUCTIONS_README.md` |

Code: `scripts/rerun_nexus.py` (runner), `scripts/nexus_report.py` (tables), `scripts/rerun_report.py nexus af57ce3` (assertion report), `scripts/calibrate_manhattan.py`,
`scripts/feature_p99.py`; simulator switches `--nocrypto_mode`, `--nolstm_mode`, `--feature_p99_file`, `--cls_theta_file`, `--lightweight_mode`.
Design: each of the eight variants is a separate run, pooled (macro MCC over the eight plus per variant); an out-of-scope baseline scores zero detection.
