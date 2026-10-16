# Per-packet RSU evaluation time (Build 1, B3), measured 2026-10-16

Run: `vg_meas_rsu_eval` (A5, p = 40, seed 2, detection only, 70 s, full configuration, `--aux_logs=1`), one process alone on the machine (load average 1.6 before and 2.0 after; a
foreign workload of 4 low-load processes was present). Source: `crypto_timing_log`, operation `lrad_rsu` (the RSU rule engine: S2-full, S5-S8, R_anom gate, D_RSU).

| operation | calls | mean (us) | median (us) | p95 (us) |
|---|---|---|---|---|
| lrad_rsu | 11,480 | 6.5 | 0.70 | 1.5 |
| lrad_obu | 56,133 | 1.6 | 1.6 | 3.3 |
| verify (ML-DSA-87) | 10,499 | 38.0 | 40.5 | 43.8 |
| sign | 17,069 | 89.8 | 76.4 | 172.8 |

The simulator's existing constants are medians of these per-operation logs (`CONST_VERIFY_US` 40.65 us), so the RSU evaluation constant is the median: **0.70 us per packet** (`--rsu_eval_us`).
It is charged as forwarding delay at an RSU on every packet the RSU forwards when the OBU stage is off (AB1), where the RSU is the only evaluator; with the OBU stage the RSU analyses only
escalated packets, off the forwarding path. At 0.70 us against per-hop delays of 10-30 ms the predicted latency difference between AB1 and Full is below 0.01 %, so the paper's latency prediction
cannot be separated from noise at this scale; the mean (6.5 us, skewed by occasional slow calls) would still be below 0.1 %.
