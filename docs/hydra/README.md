# Hydra (IEEE Networking Letter): where everything is

| What | File |
|---|---|
| Paper source | `ieee_letter_hydra.tex` (was `docs/ieee letter.tex`) |
| Audit page (paper says / code does / same or different) | `AUDIT_HYDRA.md` |
| Result table: pooled breach rate per configuration and p (and per variant) | `hydra_breach.csv` |
| Job manifest (164 runs, tag af57ce3) | `hydra_manifest.json` |
| Figures (png and pdf): pooled breach rate vs p for the four configurations, breach rate by variant | `figures/hydra_breach_pooled.*`, `figures/hydra_breach_by_variant.*` |
| Manhattan speed traces used for the low/high mobility arms (10 and 140 km/h) | `manhattan_speed_traces.csv` |
| Manhattan extract and trace description (shared with NEXUS) | `../nexus/MANHATTAN_TRACE_2026-10-11.md` |
| Status, decisions, history | `../PACKAGE_2026-10-11.md`, `../INSTRUCTIONS_README.md` |

Code: `scripts/rerun_hydra.py` (runner), `scripts/hydra_report.py` (table), `scripts/make_manhattan.py` and `make_manhattan_speeds.py` (traces);
simulator switches `--hydra_dwell`, `--hydra_compromise`, `--hydra_speed_kmh`. Rebuild the table with `python3 scripts/hydra_report.py` and the figures with `scripts/plot_hydra_nexus.py`.
