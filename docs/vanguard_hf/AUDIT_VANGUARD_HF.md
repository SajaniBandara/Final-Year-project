# Audit page: VANGUARD-HF (paper says / code does / same or different)

Written for: the supervisor. Tags 9953b68, 39f3057, 49ada58, 37e3589; 181 s, seed 1; tables in this folder (`vanguard_report.md`, `vanguard_exp*.csv`, `vanguard_ablations.csv`).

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
