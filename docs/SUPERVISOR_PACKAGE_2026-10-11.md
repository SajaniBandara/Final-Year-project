# Package for the supervisor, 2026-10-11

Everything in one file: status, decisions, rows where a baseline beats us, each paper's tables, each paper's audit page, the offline ablations and the Manhattan note. Seed 1, 181 s, event-based scoring (M1 / DR / FPR from detection-only runs). Source files and figures are listed at the end.

## 1. Status

| Paper | Runs | Failed assertions | Ablated beats full beyond CI | Flat series |
|---|---|---|---|---|
| PHANTOM | 723 | 40 of 9,111, all 'same TP+FN' pairs, explained | 7 points, all AB1 (OBU stage false alarms) | none |
| VANGUARD-HF | 868 | 120 of 10,962, none open | AB1 at A7 p20/p80; AB6 at A7 p20/p40 (witness alarms on RSUs that never act) | none |
| Hydra | 164 | n/a (no defence, no ablation) | n/a | n/a |
| NEXUS | 591 | 30 of 7,250, all 'same TP+FN' pairs, explained | none | none |

Fixes asked for: (1) speed assertion = window average, done; (2) AB7 asserts quarantine-contained = 0, done; (3) S4 blame above the benign p99 and never a blocked vehicle, closed loop A3/A4 seeds 2,3 honest quarantined 0.0-3.6 %, T_min 0.30 kept; (4) classification head with per-RSU benign quantile, pooled MCC on seeds 2,3 head 0.429 vs bar 0.272, SFTO theta 0.59 -> 0.56, retagged; (5) S1 untouched; (6) no N = 200.

## 2. Decisions needed

1. The hop-proof penalty inside D_RSU inflates honest quarantines (27-35 % of vehicles in A5/A6 closed loop) but is also what contains A4 (26/44 -> 0 without it). Build an explicit D_RSU penalty, or accept?
2. Controller compromise point: the instruction says p >= 33 %, the paper's table 1/2/3/4 controllers at <33, >=33, >=66, 100. Which defines AB9, AB10, AB12?
3. Local forwarding suspension (eq:local_quarantine) is off in all runs; effect small (full-arm M1 0.735 -> 0.725 on seeds 2,3). Turn on (full rerun) or leave?
4. Manhattan: head thresholds recalibrated on benign Manhattan runs (the frozen Los Angeles ones gave FPR 0.168). Also recalibrate S1, TAP and SFTO there?
5. NEXUS and Hydra are separate runs pooled (ruling of 2026-10-08); the restated text says 'simultaneously active'. Confirm.
6. OK to publish eFADE (M1 about 0.03 in this simulator; refreshing its path is worse) and Hydra 'both' (0.01-0.02 below compromise only) as found?
7. Accept the simplified training scheme for the offline ablations (level 0.37 vs 0.429 tuned; only differences between arms are read)?

## 3. Rows where a baseline beats us

PHANTOM Exp 5, p = 40, detection only (M1 / DR / FPR):

| Variant | PHANTOM | Baseline (TAP for S1-S2, SFTO for S3-S4) | Lightweight |
|---|---|---|---|
| S1 | 0.729 / 0.982 / 0.050 | TAP 0.875 / 0.926 / 0.011 | 0.394 / 0.425 / 0.037 |
| S2 | 0.807 / 0.953 / 0.068 | TAP 0.791 / 0.693 / 0.005 | 0.689 / 0.754 / 0.057 |
| S3 | 0.973 / 1.000 / 0.027 | SFTO 0.976 / 1.000 / 0.024 | 0.122 / 0.048 / 0.008 |
| S4 | 0.898 / 0.911 / 0.004 | SFTO 0.742 / 0.750 / 0.007 | 0.290 / 0.185 / 0.003 |

TAP beats PHANTOM on S1 (0.875 vs 0.729); SFTO ties on S3. PHANTOM has the higher DR throughout; its M1 on S1 is limited by S1 false alarms (FPR 0.050 vs 0.011). On Manhattan (NEXUS N1) TAP also leads on S1 (0.81-0.91 vs 0.37-0.66) and S2 (0.77-0.81 vs 0.60-0.79). No baseline was tuned.

## 4. PHANTOM

### Tables

Exp 2, speed, p = 60 % (M1 of PHANTOM / baseline / Lightweight):

| km/h | S1 | S2 | S3 | S4 |
|---|---|---|---|---|
| 10 | 0.549 / 0.806 / 0.457 | 0.733 / 0.806 / 0.664 | 0.953 / 0.993 / 0.146 | 0.925 / 0.845 / 0.292 |
| 40 | 0.679 / 0.836 / 0.354 | 0.751 / 0.801 / 0.679 | 0.979 / 0.991 / 0.125 | 0.972 / 0.908 / 0.304 |
| 70 | 0.673 / 0.834 / 0.392 | 0.801 / 0.818 / 0.702 | 0.971 / 0.975 / 0.106 | 0.862 / 0.742 / 0.285 |
| 100 | 0.672 / 0.836 / 0.321 | 0.810 / 0.826 / 0.704 | 0.967 / 0.966 / 0.113 | 0.830 / 0.636 / 0.232 |
| 130 | 0.661 / 0.816 / 0.303 | 0.815 / 0.830 / 0.695 | 0.967 / 0.965 / 0.140 | 0.862 / 0.634 / 0.220 |
| 150 | 0.714 / 0.860 / 0.326 | 0.831 / 0.816 / 0.711 | 0.971 / 0.966 / 0.138 | 0.882 / 0.625 / 0.192 |

Exp 1, penetration (delay 100 ms for S1, S2), M1 of PHANTOM / baseline:

| p (%) | S1 | S2 | S3 | S4 |
|---|---|---|---|---|
| 20 | 0.683 / 0.826 | 0.719 / 0.771 | 0.952 / 0.972 | 0.940 / 0.718 |
| 40 | 0.729 / 0.875 | 0.807 / 0.791 | 0.973 / 0.976 | 0.898 / 0.742 |
| 60 | 0.729 / 0.875 | 0.832 / 0.823 | 0.973 / 0.976 | 0.875 / 0.728 |
| 80 | 0.738 / 0.890 | 0.832 / 0.830 | 0.975 / 0.979 | 0.874 / 0.736 |
| 100 | 0.797 / 0.904 | 0.852 / 0.840 | 1.000 / 0.000 | 0.887 / 0.742 |

Exp 3 (scale) and Exp 4 (AOEI), AB13 and the ablations are in `phantom_exp23/current_rerun/*.csv`; AB13 summary: the mobility-adjusted threshold helps only at 10 km/h (18 and 21 ms: DR 0.745 vs 0.392 and 0.754 vs 0.422); at 60 km/h, where the static cutoff 24.578 ms was calibrated, they are equal; at >= 130 km/h the static cutoff is equal or better for 18 ms.

### Audit page: PHANTOM (paper says / code does / same or different)

 Code state: tags 9953b68, 39f3057, 49ada58, 37e3589; runs at 181 s, seed 1; tables: `docs/rerun/phantom_report.md`.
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

## 5. VANGUARD-HF

### Tables

Exp 1, forwarding intensity 100 %, macro M1 over S5-S8:

| p (%) | VANGUARD-HF | Lightweight | adapted eFADE |
|---|---|---|---|
| 20 | 0.477 (DR 0.491, FPR 0.063) | 0.000 (DR 0.000, FPR 0.000) | 0.012 (DR 0.001, FPR 0.000) |
| 40 | 0.479 (DR 0.483, FPR 0.038) | 0.000 (DR 0.000, FPR 0.000) | 0.008 (DR 0.001, FPR 0.000) |
| 60 | 0.483 (DR 0.470, FPR 0.012) | 0.000 (DR 0.000, FPR 0.000) | 0.020 (DR 0.002, FPR 0.000) |
| 80 | 0.457 (DR 0.451, FPR 0.002) | 0.000 (DR 0.000, FPR 0.000) | 0.020 (DR 0.002, FPR 0.000) |
| 100 | 0.465 (DR 0.451, FPR 0.003) | 0.004 (DR 0.000, FPR 0.000) | 0.021 (DR 0.002, FPR 0.000) |

Exp 2, speed, p = 60 %:

| km/h | VANGUARD-HF | Lightweight | adapted eFADE |
|---|---|---|---|
| 10 | 0.653 (DR 0.704, FPR 0.026) | 0.008 (DR 0.000, FPR 0.000) | 0.037 (DR 0.004, FPR 0.000) |
| 40 | 0.518 (DR 0.529, FPR 0.018) | 0.000 (DR 0.000, FPR 0.000) | 0.040 (DR 0.005, FPR 0.000) |
| 70 | 0.450 (DR 0.439, FPR 0.014) | 0.000 (DR 0.000, FPR 0.000) | 0.033 (DR 0.005, FPR 0.000) |
| 100 | 0.440 (DR 0.413, FPR 0.012) | 0.003 (DR 0.000, FPR 0.000) | 0.043 (DR 0.006, FPR 0.000) |
| 130 | 0.432 (DR 0.400, FPR 0.013) | -0.001 (DR 0.000, FPR 0.000) | 0.028 (DR 0.003, FPR 0.000) |
| 150 | 0.421 (DR 0.390, FPR 0.013) | 0.000 (DR 0.000, FPR 0.000) | 0.024 (DR 0.002, FPR 0.000) |

Exp 3, vehicles, p = 40 %:

| N | VANGUARD-HF | Lightweight | adapted eFADE |
|---|---|---|---|
| 100 | 0.590 (DR 0.548, FPR 0.018) | 0.000 (DR 0.000, FPR 0.000) | 0.046 (DR 0.005, FPR 0.000) |
| 160 | 0.574 (DR 0.567, FPR 0.030) | 0.000 (DR 0.000, FPR 0.000) | 0.033 (DR 0.003, FPR 0.000) |
| 220 | 0.584 (DR 0.593, FPR 0.036) | 0.000 (DR 0.000, FPR 0.000) | 0.027 (DR 0.002, FPR 0.000) |
| 280 | 0.602 (DR 0.615, FPR 0.036) | -0.006 (DR 0.000, FPR 0.000) | 0.026 (DR 0.002, FPR 0.000) |
| 340 | 0.463 (DR 0.466, FPR 0.044) | 0.000 (DR 0.000, FPR 0.000) | 0.033 (DR 0.002, FPR 0.000) |
| 400 | 0.559 (DR 0.579, FPR 0.034) | 0.000 (DR 0.000, FPR 0.000) | 0.025 (DR 0.002, FPR 0.000) |

Exp 4, AOEI (selectivity and copy-destination divergence):

| AOEI | VANGUARD-HF | Lightweight | adapted eFADE |
|---|---|---|---|
| 0.1 | 0.529 (DR 0.568, FPR 0.073) | 0.000 (DR 0.000, FPR 0.000) | 0.002 (DR 0.000, FPR 0.000) |
| 0.28 | 0.497 (DR 0.542, FPR 0.081) | 0.002 (DR 0.000, FPR 0.000) | 0.006 (DR 0.000, FPR 0.000) |
| 0.46 | 0.503 (DR 0.541, FPR 0.068) | 0.000 (DR 0.000, FPR 0.000) | 0.008 (DR 0.000, FPR 0.000) |
| 0.64 | 0.516 (DR 0.519, FPR 0.041) | 0.000 (DR 0.000, FPR 0.000) | 0.006 (DR 0.001, FPR 0.000) |
| 0.82 | 0.479 (DR 0.482, FPR 0.038) | 0.002 (DR 0.000, FPR 0.000) | 0.005 (DR 0.001, FPR 0.000) |
| 1.0 | 0.494 (DR 0.497, FPR 0.037) | 0.000 (DR 0.000, FPR 0.000) | 0.011 (DR 0.001, FPR 0.000) |

Exp 5, default point (M1 per variant):

| Method | S5 | S6 | S7 | S8 | macro M1 | macro DR | macro FPR |
|---|---|---|---|---|---|---|---|
| VANGUARD-HF | 0.467 | 0.527 | 0.409 | 0.511 | 0.479 | 0.483 | 0.038 |
| Lightweight | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| adapted eFADE | -0.008 | 0.026 | -0.008 | 0.024 | 0.008 | 0.001 | 0.000 |

Ablations at p = 40 (detection-only M1 per variant; closed-loop containment counts and UFCR):

| Arm | S5 | S6 | S7 | S8 | contained by quarantine | by revocation | UFCR (CP variants) |
|---|---|---|---|---|---|---|---|
| full | 0.467 | 0.527 | 0.409 | 0.511 | 55 | 0 | 1.000 |
| AB1 no OBU stage | 0.492 | 0.550 | 0.429 | 0.498 | 44 | 0 | 1.000 |
| AB4 direct hop lookup | 0.467 | 0.527 | 0.409 | 0.511 | 55 | 0 | 1.000 |
| AB6 witness penalty off | 0.467 | 0.527 | 0.451 | 0.481 |  |  | n/a |
| AB7 quarantine off | 0.467 | 0.527 | 0.408 | 0.512 | 0 | 5 | 1.000 |
| AB8 single-RSU commit | 0.466 | n/a | 0.409 | n/a | 11 | 0 | 0.000 |
| AB9 no isolation | 0.467 | n/a | 0.409 | n/a | 12 | 0 | 1.000 |
| AB10 forged keys | 0.464 | 0.524 | 0.409 | 0.509 | 52 | 1 | 1.000 |
| AB12 legitimise | 0.467 | n/a | 0.409 | n/a | 12 | 0 | 0.000 |

### Audit page: VANGUARD-HF (paper says / code does / same or different)

 Tags 9953b68, 39f3057, 49ada58, 37e3589; 181 s, seed 1; tables in this folder (`vanguard_report.md`, `vanguard_exp*.csv`, `vanguard_ablations.csv`).

| # | Item | Paper says | Code does | Verdict | Action and evidence |
|---|---|---|---|---|---|
| 1 | Scoring node (audit a) | suspect, not observer | every S5-S8 alarm is emitted with `prev_sender` (the suspect), mapped to its covering RSU; R_anom with the RSU whose counter fired | SAME | the 9-17 % A5-A8 false alarms are on nodes that attack in that run (97-100 %), not a wrong node |
| 2 | Hidden-forwarding truth | latched from a node's first attack action until quarantine | scorer used per-cycle action | DIFFERENT, fixed | `hf_label=auto`: latched to end in detection-only, until quarantine in closed loop; pooled M1 0.424 -> 0.508 (seeds 2,3) |
| 3 | Witness (audit b) | 2f + 1 distinct verified alerts, f = 1, W = 10 s | C++ default f = 2, W = 11 (2026-09-14 optimum); quorum alarm counted at the crossing | DIFFERENT, fixed | paper values >= code on all four A7/A8 points (seeds 2,3); defaults flipped 2026-10-11; AB6 wired (M1 -0.003 to -0.100 when off) |
| 4 | Controller penalty on active HF | penalise a controller only on f + 1 independent RSUs' evidence (eq:ctrl_trust_update) | penalised the malicious RSU's controller for every fabricated copy, revoking an honest controller 0.2 s after onset in 101 of 105 A5/A6 runs | DIFFERENT, fixed | `--hf_ctrl_penalty_per_copy=0` default; failover 1 -> 0, M1 unchanged |
| 5 | Contained nodes (audit c) | a contained node is no longer accused | detectors kept raising alarms after quarantine (A5 29, A6 38, A8 11 at p40) | DIFFERENT, fixed | alarms suppressed after quarantine in the simulator and the scorer; scored closed-loop FP 2 / 7 / 1 |
| 6 | Eleven features, rule windows | eq:lstm_input, S6 30 s, S7 10 s | present in that order, log1p on D_div, A_tp, R_anom; windows as written | SAME | |
| 7 | Destination diversity N_div | count of source vehicles with a delivery outside the authorised policy; 0 when none | resting value 1.0 when an RSU relayed no flow-0 traffic that cycle | DIFFERENT, left | the model was trained that way; changing it means retraining |
| 8 | AB4 substitute | b_hop from a direct policy-table lookup, same signal | was a vacuous pass (S5 fired 0 times); now `--ab4_hop_direct` | DIFFERENT, fixed | identical M1/DR/FPR/TP+FN to the full arm, 170,501 next-hop exposures counted |
| 9 | AB8-AB12 on S5/S7 | controller compromised at p >= 33 % | the compromise ladder was set only by A1 and A3, so these arms were inert on A5/A7 | DIFFERENT, fixed | `--ab_compromise_model=1` on every arm of A5/A7; detection-only full arm bit-identical on/off |
| 10 | Exp 4 | selectivity and copy-destination divergence, six AOEI points | `--hf_copy_div` added; points interpolated from the four anchors: (ratio, d_div) = (0.05, 0.98), (0.118, 0.764), (0.226, 0.548), (0.53, 0.332), (0.82, 0.144), (1.0, 0) | DIFFERENT, built | knob moves the copy destination only for forwarders with two or more reachable candidates |
| 11 | FADE baseline | measurement rules on the current path | path configured at t = 1.08 s and once at attack start, then fixed | DIFFERENT, tested, kept | refreshing every epoch is worse (M1 0.003 vs 0.032 on seeds 2,3); FADE barely detects here either way; disclose, not tuned |
| 12 | Run protocol text | six speeds, six N | as the PHANTOM page; AB8 for S6/S8 not run (data-plane variants issue no FlowMod) | DIFFERENT, text must be updated | |

Open for VANGUARD-HF: closed-loop honest quarantines in A5/A6 (27-35 % of vehicles) through the D_RSU hop-proof penalty, the same mechanism as PHANTOM item 2; A7 witness alarms on RSUs that never act (explains AB6 and AB1 beating the full arm at A7).

## 6. Hydra

### Table

Pooled breach rate (macro mean of the eight variants), no defence:

| p (%) | neither | mobility only | compromise only | both |
|---|---|---|---|---|
| 20 | 0.041 | 0.071 | 0.122 | 0.109 |
| 40 | 0.124 | 0.224 | 0.383 | 0.372 |
| 60 | 0.185 | 0.351 | 0.448 | 0.434 |
| 80 | 0.258 | 0.397 | 0.534 | 0.514 |
| 100 | 0.313 | 0.444 | 0.601 | 0.586 |

Per variant at p = 60 %:

| Configuration | S1 | S2 | S3 | S4 | S5 | S6 | S7 | S8 |
|---|---|---|---|---|---|---|---|---|
| neither | 0.212 | 0.006 | 0.144 | 0.209 | 0.377 | 0.090 | 0.373 | 0.068 |
| mobility | 0.125 | 0.057 | 0.077 | 0.258 | 0.369 | 0.990 | 0.366 | 0.563 |
| compromise | 0.212 | 0.271 | 0.144 | 0.209 | 0.377 | 1.000 | 0.373 | 1.000 |
| both | 0.125 | 0.273 | 0.077 | 0.258 | 0.369 | 1.000 | 0.366 | 1.000 |

### Audit page: Hydra (paper says / code does / same or different)

 Tag af57ce3, Manhattan (real OSM extract), 181 s, seed 1, no defence, 164 runs; table `hydra_breach.csv` (this folder).

| # | Item | Letter says | Code does | Verdict | Note |
|---|---|---|---|---|---|
| 1 | Taxonomy (eq:exhaustive, 2 x 2 x 2 = 8) | promise x plane x mechanism | A1-A8 are S1-S8: control plane A1, A3, A5, A7, data plane A2, A4, A6, A8; deadline A1-A4, destination A5-A8 | SAME | |
| 2 | Deadline and destination indicators (eq:chi-tau, eq:chi-dest) | chi_tau = 1 when delivery misses tau; chi_D = 1 when a copy lands outside D(p) | measured as TVR (late safety-critical hop observations / observations) and copies sent / distinct packets observed (capped at 1); the eavesdrop counter is not used because it counts ambient overhearing | SAME in meaning, definition stated | |
| 3 | Dwell window (eq:handoff-rate, eq:dwell, Algorithm "Data Plane Procedure") | a data-plane actor acts once per window omega = 2R/s, opportunities recur at lambda = s/L | `--hydra_dwell`: at most one action per zone residence L/s (L = 250 m = 2R) for A2, A6, A8; the speed is the trace's configured speed on every node | SAME for A2, A6, A8 | |
| 4 | Stream variant S4 | inject a low-rate stream inside the window then stop | not window-limited: with L = 2R the window is the whole residence, so the restriction would be vacuous | DIFFERENT, stated | A4 breach is identical across the compromise switch |
| 5 | Compromise removes the window | a compromised controller holds the state and races no window | `--hydra_compromise=1` removes the limit for A2, A6, A8; control-plane variants are performed by the compromised controller by definition, so the switch does nothing to them | SAME | A2 attack actions at p40: 196 -> 1,529 (mobility) -> 7,722 (compromise) |
| 6 | Analytical terms (Psi, Phi_tau, Omega, Phi_D, Sigma) | closed forms | not simulated; the experiment measures breach rates only | SAME (analysis only) | |
| 7 | Four configurations | neither, mobility only, compromise only, both; low speed where mobility is off, high where on | speeds 10 and 140 km/h Manhattan traces (time-scaled; mean moving 10.8 and 135.5 km/h; p95 18 and 211, max 37 and 513 km/h) | SAME, trace extremes disclosed | |
| 8 | Prediction: both dominates throughout | stated in the text | neither < mobility < compromise at every p; both is 0.01-0.02 BELOW compromise only | NOT reproduced | data-plane variants saturate at 1.0; control-plane variants show lower breach on the fast trace (traffic differs); report as found |
| 9 | "No defence" | letter has no defence | `nodef` arm: LRAD OBU/RSU off, quarantine off, detection-only | SAME | |
| 10 | Wording | "simulated separately and pooled" | eight single-variant runs per configuration and p, macro mean | SAME | |

Pooled macro breach rate, p = 20 / 40 / 60 / 80 / 100: neither 0.041 / 0.124 / 0.185 / 0.258 / 0.313; mobility 0.071 / 0.224 / 0.351 / 0.397 / 0.444; compromise 0.122 / 0.383 / 0.448 / 0.534 / 0.601; both 0.109 / 0.372 / 0.434 / 0.514 / 0.586.

## 7. NEXUS

### Tables

N1, macro M1 over the eight variants (DR / FPR for NEXUS):

| p (%) | NEXUS | Lightweight | TAP | SFTO-Guard | eFADE |
|---|---|---|---|---|---|
| 20 | 0.679 (DR 0.915, FPR 0.121) | 0.153 | 0.197 | 0.192 | 0.008 |
| 40 | 0.725 (DR 0.924, FPR 0.107) | 0.163 | 0.209 | 0.184 | 0.006 |
| 60 | 0.675 (DR 0.904, FPR 0.090) | 0.168 | 0.212 | 0.176 | 0.009 |
| 80 | 0.640 (DR 0.882, FPR 0.077) | 0.160 | 0.212 | 0.179 | 0.007 |
| 100 | 0.594 (DR 0.853, FPR 0.055) | 0.142 | 0.212 | 0.043 | 0.007 |

N2, vehicles, p = 40 %, macro M1:

| N | NEXUS | Lightweight | TAP |
|---|---|---|---|
| 100 | 0.705 | 0.154 | 0.211 |
| 160 | 0.721 | 0.166 | 0.208 |
| 220 | 0.699 | 0.170 | 0.205 |
| 280 | 0.667 | 0.162 | 0.201 |
| 340 | 0.662 | 0.158 | 0.197 |
| 400 | 0.601 | 0.164 | 0.192 |

N3, layer ablation, macro M1:

| p (%) | Full NEXUS | No-Crypto | No-LSTM | No-ZeroTrust |
|---|---|---|---|---|
| 20 | 0.679 | 0.679 | 0.622 | 0.679 |
| 40 | 0.725 | 0.725 | 0.608 | 0.720 |
| 60 | 0.675 | 0.675 | 0.562 | 0.674 |
| 80 | 0.640 | 0.640 | 0.537 | 0.629 |
| 100 | 0.594 | 0.594 | 0.497 | 0.576 |

No-Crypto equals Full because the substitute keeps the same signals (cost: 31,985 timestamps and 141,749 next hops exposed in A5 p40). No-ZeroTrust keeps M1 but breaks M11: UFCR 100 -> 0, failover events 2 -> 0, 179 of 179 FlowMods legitimised, 70,330 forged proofs accepted (A5 p40).

### Audit page: NEXUS (paper says / code does / same or different)

 Tag af57ce3, Manhattan, 181 s, seed 1; tables `nexus_n1.csv`, `nexus_n2.csv`, `nexus_n3.csv` (this folder) (produced by `scripts/nexus_report.py` once the 591 runs finish).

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

## 8. Offline ablations on the final detector (AB2, AB3, AB5)

Replaces the earlier reconstruction-path scripts (`ab2_centralized_baseline.py`, `ab3_feature_ablation.py`, `poison_sweep.py`), which scored a rule that is no longer the deployed one.
Code `lstm_pipeline/src/ab_offline_head.py`, grid `scripts/run_ab_offline.sh`, table `scripts/ab_offline_report.py` -> `docs/ab_offline_results.txt`, per-run JSON in `lstm_pipeline/ab_offline/`.

Method. Every arm uses the same simplified, fixed-hyperparameter federated scheme (R = 30 rounds, lr 1e-3, batch 64, 3 local epochs; no arm gets a larger tuning budget), then the final
head procedure: frozen encoder, `fc_cls` trained with weighted BCE on the seed 6-8 windows (event labels), per-RSU threshold = max(0.05, 99th percentile of the RSU's benign validation
P(attack)) on validation seeds 2 and 3, MCC pooled over A1, A2, A5-A8 + benign. Three training seeds per cell, mean +- sd; seed 1 never decides. The absolute level (about 0.37) is below
the tuned final model (0.429) because of the simplified scheme; only differences between arms are meaningful, and only beyond the spread of about +-0.01.

| Ablation | Arm | Pooled val MCC | Notes |
|---|---|---|---|
| AB2 federated vs centralised (M1, M10) | federated, BRFA-v2 | 0.374 +- 0.010 (test 0.374 +- 0.011) | 0 raw rows leave the RSUs |
| | centralised | 0.360 +- 0.012 (test 0.370 +- 0.021) | 4,800 raw benign training windows leave the RSUs; no detection gain |
| AB3 zeroed proof column (M1 per variant) | full, 11 features | 0.374 +- 0.010 | |
| | pi_delay zeroed (feature 3) | 0.377 +- 0.014 | A1 0.36 vs 0.37, A2 0.51 vs 0.51: no measurable loss |
| | pi_hop zeroed (feature 4) | 0.371 +- 0.007 | A5 0.12 vs 0.14, A7 0.13 vs 0.16: at most -0.03, within about two spreads |
| AB5 poisoned fraction rho (M1, M8 = MCC(0) - MCC(rho)), 50x-scaled submissions | BRFA-v2 rho = 0 / 0.05 / 0.10 / 0.15 / 0.20 / 0.25 | 0.374 / 0.370 / 0.373 / 0.346 / 0.351 / 0.329 | M8 = 0.004 / 0.001 / 0.028 / 0.023 / 0.045 |
| | FedAvg rho = 0 / 0.05 / 0.10 / 0.15 / 0.20 / 0.25 | 0.382 / -0.027 +- 0.106 / 0.000 / 0.000 / 0.000 / 0.000 | diverges (non-finite weights, no usable detector, scored MCC 0) in 3 of 3 seeds at every rho >= 0.10 |

Reading. (1) Federated training costs no detection quality against centralised (0.374 vs 0.360, inside the spread) and keeps raw rows on the RSUs: the privacy cost is the whole difference.
(2) Neither proof column adds a measurable gain as an LSTM input at this budget; their value is in the rule engine (the proofs still gate the rules in the ablated arm). (3) BRFA-v2 holds
within 0.005 of clean up to rho = 0.10 and degrades gently beyond (0.045 at rho = 0.25, which is the PBFT bound); naive FedAvg is destroyed by a 5 % poisoned fraction.
Disclosure: poisoning is 50x scaling of the submitted weights (the planned sign flip was replaced earlier); rho = 0 spread across training seeds is +-0.010, which is the noise floor for M8.

## 9. Manhattan extract

("tell me when the Manhattan extract is ready").

**Status: ready.**

| Item | Value |
|---|---|
| Source | real OpenStreetMap data, Overpass API (kumi.systems mirror), 2026-10-11; no netgenerate, no synthetic grid |
| Area | Midtown Manhattan, bbox 40.7459, -73.9959 .. 40.7639, -73.9722 (lat, lon); ways clipped to the box |
| Network | SUMO 1.27 `netconvert`, osmNetconvert typemap, same TLS options as the Los Angeles extract; 2015 x 2006 m (LA trace: 1578 x 1874 m, RSU grid 8 x 8 at 250 m spacing fits both); 722 passenger edges, 552 in the main connected component |
| Vehicles | 400 in a fixed random order (seed 20261009), departures uniform over 0-44 s, ids 0..N-1 give the nested subsets N = 100..400 exactly as the LA `mobility_urban_N400_perm.tcl`; multi-leg random routes of at least 3.6 km, every vehicle stays in the network until 181 s (verified, 4 repair rounds) |
| Speed (all samples) | mean 25.6 km/h, p95 53.9 km/h, max 119 km/h; 78 % of samples moving, mean while moving 32.9 km/h |
| File | `~/ns3_g13/mobility/mobility_manhattan_N400_perm.tcl` (63,391 waypoint events); inputs and routes in `sumo_sim/manhattan/`; script `scripts/make_manhattan.py` |
| Smoke | full 181 s A1 p40 detection-only run on tag 49ada58, Gurobi loaded, rc 0 |

Two things to know before Hydra and NEXUS results are read:

1. **The frozen LSTM does not transfer.** On Manhattan the head (trained and calibrated on Los Angeles) fires 9,920 times in the A1 smoke run and the
   detection-only FPR is 0.168 (LA: 0.050). The directive says thresholds are set once on the default trace; for a new city the benign calibration has
   to be redone (benign runs on Manhattan, validation seeds). Decision needed: recalibrate the per-RSU thresholds on Manhattan benign data (and say so),
   or report the frozen detector as is and call it a generalisation result.
2. **Slow and fast variants** for Hydra's "low and high speed" arms are not generated yet (time-scaled copies, as for LA).

Not yet built, and needed before any Hydra or NEXUS run: the joint attack mode (see the verification document).

## 10. Where the files are

PHANTOM `docs/phantom_exp23/`, VANGUARD-HF `docs/vanguard_hf/`, Hydra `docs/hydra/`, NEXUS `docs/nexus/` (each with a README, tables, figures, audit page, report and manifest); decisions history `docs/INSTRUCTIONS_README.md`; code-versus-specification check `docs/EXPERIMENT_VERIFICATION_v2_2026-10-11.md`.
