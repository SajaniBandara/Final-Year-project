# Audit page: PHANTOM (paper says / code does / same or different)

Written for: the supervisor. Code state: tags 9953b68, 39f3057, 49ada58, 37e3589; runs at 181 s, seed 1; tables: `docs/rerun/phantom_report.md`.
Where the paper and the code differed, the paper's version was built behind a flag and run on seeds 2 and 3; the better was kept, ties to the paper; seed 1 decided nothing.

| # | Item | Paper says | Code does | Verdict | Action and evidence |
|---|---|---|---|---|---|
| 1 | Batch verification failure | on failure fall back to individual verification and name the forger (eq:batch_fallback) | until 2026-10-10 one failed signature penalised every sender in the 50 ms window | DIFFERENT, fixed | `--batch_fallback=1` default; batch-caused trust decrements 43 -> 2 (A1 seed 2); M1/DR/FPR identical |
| 2 | Hop-proof penalty inside D_RSU (BTMM site) | b_pi is the verifier's own proof | the record's default-false `stark_hop_ok` is charged to the sender whenever any detector raised D_RSU, including overheard packets | DIFFERENT, left | `--btmm_intended_only=1` removes it (honest quarantine state 36 -> 0) but A4 containment 26/44 -> 0; attackers must stay contained, so kept off; decision for the supervisor |
| 3 | S4 attribution | blame the node generating the table pressure | highest packet-in rate vehicle, now only above the benign p99 (51 per cycle) and never an already blocked vehicle | fixed (supervisor fix 3) | closed loop A3/A4 seeds 2,3: honest quarantined 0.0-0.6 %, attackers contained |
| 4 | Threshold calibration | non-parametric 99th percentile per RSU validation split | per-RSU head thresholds = max(0.05, 99th percentile of benign validation P(attack)); U_thresh 0.37 by best MCC at FPR <= 1 % | SAME | `cls_theta.json`, `CALIBRATION_2026-10-09.md` |
| 5 | Classifier | classification head with per-RSU benign quantile | head is the default (`--enable_lstm_cls`), pooled MCC 0.429 vs reconstruction bar 0.272 on validation seeds 2,3 | SAME after fix 4 | `cls_event_results.json` |
| 6 | Mobility-adjusted baseline, EWMA variance | eq:mobility_baseline, eq:ewma_variance | implemented; AB13 replaces it with a fixed cutoff (24.578 ms, median of S1's own threshold on a benign 60 km/h run) | SAME | AB13: at 10 km/h adaptive DR 0.745 vs static 0.392 (18 ms); equal at 60; mixed at 140 |
| 7 | Controller compromise ladder | "<33 %: 1, 33-66 %: 2, >= 66 %: 3, 100 %: 4" (simulation table) | A1/A3 follow the table; the AB9/AB10/AB12 substitutes act from p >= 33 % (the supervisor's wording) | DIFFERENT (instruction vs paper table) | at p = 20 the ablations equal the full arm while one controller is compromised; stated, decision for the supervisor |
| 8 | Local forwarding suspension (eq:local_quarantine) | OBU suspends the flagged flow until RSU confirmation or timeout | default OFF (`--enable_local_quarantine=0`) | DIFFERENT, left | seeds 2,3, A1/A2 p40: full-arm M1 0.735 -> 0.725, DR +0.01..0.02, PDR within 2 points; AB1 arm unchanged; effect small; turning it on is a full rerun |
| 9 | STARK proofs | zero-knowledge timing proof | modelled commitment (valid iff delay <= Delta_max), cost from measured constants (verify 40.65 us, STARK 0.06 us, consensus 6071 us) | DIFFERENT by design | disclosed in the text; M7 constants on one idle host |
| 10 | M4 | prevention rate and mean latency over attackers that acted before containment | two columns, containment by quarantine and by revocation counted separately | SAME | `lmit_*` columns |
| 11 | Witness (A1/A2 path) | f = 1, W = 10 s | C++ default f = 2, W = 11 until 2026-10-11 (now 1, 10); runs passed the paper values explicitly | DIFFERENT, fixed | A1-A4 closed loop identical either way |
| 12 | TAP quarantines 92 honest nodes in a benign run | n/a | TAP blacklists on the first packet whose abs(v - PPAT) exceeds the margin, no evidence accumulation | explained | margin matched to LRAD's benign rate (5.623 ms), not tuned |
| 13 | Run protocol text | speeds {10, 60, 100, 140}, N {100, 150, 200}, four AOEI points, cycles 30-178 | six speeds {10..150}, N to 400, six AOEI points, scoring per RSU node-cycle on cycles 45-179, Exp 2 at p = 60 | DIFFERENT, paper text must be updated | `EXPERIMENT_VERIFICATION_v2_2026-10-11.md` |

Open for PHANTOM: items 2, 7 and 8 need the supervisor's ruling; the offline AB2, AB3 and AB5 retrains still have to be ported to the head.
