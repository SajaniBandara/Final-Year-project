# Audit page: NEXUS (paper says / code does / same or different)

Written for: the supervisor. Tag af57ce3, Manhattan, 181 s, seed 1; tables `nexus_n1.csv`, `nexus_n2.csv`, `nexus_n3.csv` (this folder) (produced by `scripts/nexus_report.py` once the 591 runs finish).

| # | Item | Paper / plan says | Code does | Verdict | Note |
|---|---|---|---|---|---|
| 1 | All eight variants "simultaneously active" | one run with all variants | supervisor 2026-10-08: variants simulated separately and pooled (macro MCC over the eight plus per variant); an out-of-scope baseline = zero detection | DIFFERENT by ruling | confirm the ruling still stands, the restated text says simultaneous |
| 2 | Mobility trace | Manhattan OSM | real OSM, Midtown 2.0 x 2.0 km, 400 nested vehicles, departures 0-44 s | SAME | `MANHATTAN_TRACE_2026-10-11.md` (this folder) |
| 3 | Seeds and duration | 5 seeds, 300 s | one seed, 181 s (supervisor directive 2026-10-08) | DIFFERENT by directive | |
| 4 | LSTM thresholds on a new city | per-RSU benign validation split | head thresholds recalibrated on benign Manhattan runs seeds 2,3 (`cls_theta_manhattan.json`, median 0.339); model and all other thresholds as frozen on Los Angeles | SAME rule, applied to the new trace | the frozen LA thresholds gave FPR 0.168 |
| 5 | N3 No-Crypto | HMAC for all nodes; b_delay and b_hop by direct comparison, same pipeline positions | `--nocrypto_mode`: HMAC-SHA3-512 tag over the same digest replaces ML-DSA sign/verify, plus `--ab4_direct_compare`, `--ab4_hop_direct` | SAME | witness-alert signatures stay ML-DSA |
| 6 | N3 No-LSTM | per-feature global 99th percentile detector, uniform broadcast, TCAM gate kept | `--nolstm_mode` with `feature_p99.json` (benign seeds 2,3, after warm-up); one-sided "exceeds" test as written | SAME | A_tp rests at its maximum, so a drop in authorised throughput can never exceed its p99 |
| 7 | N3 No-ZeroTrust | single controller, controller write access, controller-issued keys; p < 33 % and p >= 33 % separately | `--ab9_no_isolation --ab10_false_keys --ab12_legitimize --ab_compromise_model` | SAME | |
| 8 | Lightweight NEXUS | S1 and S2-partial, HMAC, local suspension, no ML-DSA/STARK/LSTM/witness/quarantine | `--lightweight_mode`; S3-S8 no output; local suspension flag off (as in PHANTOM) | SAME except local suspension | |
| 9 | Contained nodes | no longer accused | alarms suppressed after quarantine (af57ce3) | SAME after fix | |
| 10 | Witness | f = 1, W = 10 s | passed explicitly (source default flipped 2026-10-11) | SAME | |
| 11 | Baselines | TAP, SFTO-Guard, FADE evaluated against all eight | TAP scored on its bit in A1/A2 runs, SFTO inside the A3/A4 full detection-only run, adapted eFADE on A5-A8; zero alarms elsewhere on the same variant's full-arm log | SAME | eFADE fires rarely (disclose) |

First smoke (A7, p = 40, full arm): M1 0.680, DR 0.906, FPR 0.213; the FPR comes from witness alarms on RSUs that never act and is reported, not tuned.
