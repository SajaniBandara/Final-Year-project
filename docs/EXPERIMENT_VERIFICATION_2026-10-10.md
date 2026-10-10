# Experiment verification against the four-paper instructions (2026-10-10)

Written for: the supervisor, in reply to "provide the 4 paper split SOTA and ablation instructions again and fully verify whether the
experiments are properly implemented". Scope: every experiment and ablation the two instruction messages specify, checked against what the
runners (`scripts/rerun_phantom.py`, `scripts/rerun_vanguard.py`) actually launch and what the simulator code does for each switch.
Evidence is from the finished PHANTOM rerun (486/486, tag 9953b68) and the VANGUARD-HF rerun in progress.

Legend: **OK** verified in code and in the run outputs; **DIFF** runs, but differs from the specification (impact stated);
**MISSING** not built or not run yet.

## 1. Result in one table

| Paper | Experiments | Ablations | SOTA configurations | Overall |
|---|---|---|---|---|
| PHANTOM | Exp 1-5 OK (see 3.1) | 8 OK, 3 DIFF (AB1 metrics, AB7, AB10 metric), AB2/AB3/AB5 offline MISSING, AB13 MISSING | Full + TAP + SFTO OK; **Lightweight MISSING** | runs finished, 3 fixes + 4 items to add |
| VANGUARD-HF | Exp 1, 2, 3, 5 OK; **Exp 4 DIFF/MISSING (no d_div knob, 4 not 6 points)** | 7 OK, AB4 **wrong substitute**, AB1/AB7 DIFF, AB2/AB3/AB5 offline MISSING | Full + eFADE OK; **Lightweight MISSING** | running; AB4 must be rerun, Exp 4 incomplete |
| Hydra | none built | n/a | n/a | MISSING (needs joint-attack mode, compromise switch, dwell window, Manhattan) |
| NEXUS | none built | N3 four configurations MISSING | n/a | MISSING (needs joint-attack mode, Manhattan, N3 substitutes) |

## 2. The two fixes the instruction asked for before any run

| Instruction | Status | Evidence |
|---|---|---|
| TCAM: flow-rule timeouts matching the 9-22 s zone residence | **OK** | `tcam_attack_helper.h`: legitimate-entry idle timeout drawn uniformly 9-22 s at install (`sample_gen_idle_timeout_s`), 2026-07-16. Malicious entries are refreshed by the attacker by design. |
| TCAM: attacker in the slow regime 3.2-40 pkt/s | **OK** | `attack_rate_pps` default 20, documented band 3.2-40 (`routing.cc`). |
| Threshold: non-parametric 99th percentile of the benign reconstruction error per RSU, not z = 2.326 | **OK** | per-RSU `cls_theta.json` = max(floor 0.05, 99th percentile of benign validation P(attack)), alpha 0.01, validation seeds 2 and 3; reconstruction bar uses p99.9 of benign validation. |

## 3. PHANTOM

### 3.1 Experiments (spec vs runner)

| # | Spec | Runner | Status | Note |
|---|---|---|---|---|
| Exp 1 | p in {0,20..100} x {1.1, 2, 4} x Delta_max, S1-S4; M1, M2, M4, M6, M10, M11 | p {20..100} + one benign (p=0), delays 25/55/100/200 ms (Delta_max = 50 ms: 55 = 1.1x, 100 = 2x, 200 = 4x, 25 = extra near-threshold level), DO + CL, TAP on A1/A2, SFTO inside A3/A4 | OK | M2 = TVR column, M4 pair and M6 two columns from CL, M10 column `m10_raw_ts_exposed` (non-zero only where timestamps are exposed), M11 = UFCR. p=40 and p=60 give identical runs for A1/A3 (controller ladder, known). |
| Exp 2 | speeds; spec message 1 says {10,60,100,140}, message 2 says {10,40,70,100,130,150}; "default penetration 60 %" | six speeds, p = 40 | OK / ask | six-speed set follows message 2 and the supervisor's trace answer. **Spec says 60 % default penetration here, the paper's own Exp 5 table and the runner use 40 %.** Confirm which. |
| Exp 3 | {100,160,..,400} (message 2) | six N on one nested 400-vehicle trace, thresholds frozen | OK | paper text still says {100,150,200}; needs updating. Data flag below (N = 340). |
| Exp 4 | AOEI = selectivity ratio only; four points (message 1) or six (message 2) | six ratios 0.10-1.0; A3/A4 once (no targeting knob) | OK | A3/A4 have no selectivity knob: reported as one point. Paper text has four points; needs updating. |
| Exp 5 | M1, M2, M4, M6 per variant, default settings, B3 N/A | own runs, N = 200, p = 40, 150 km/h | OK | |

### 3.2 Ablations

| AB | Spec substitute | What the code does | Status |
|---|---|---|---|
| AB1 | RSU-only, D_OBU = 0; metrics M1, M4, M6; p 0..100 | `--enable_lrad_obu=0`, **detection-only runs only** | **DIFF**: M4 and M6 cannot be computed without closed-loop twins. Add 20 CL jobs. |
| AB2, AB3, AB5 | centralised LSTM, zeroed pi_delay column, FedAvg vs BRFA-v2 | offline retrains, **not run yet** | **MISSING** (57 trainings on the new 180 s data). |
| AB4 | direct timestamp comparison in the same pipeline position; M1, M7, M10 | `--ab4_direct_compare=1` (plain comparison, raw timestamps counted in `m10_raw_ts_exposed`), A2 only, DO + CL | OK |
| AB7 | trust updates continue and are logged; only the T_min check is suppressed | `--enable_quarantine=0` returns at the top of `trust_update_positive/negative`: **trust never moves and nothing is logged** | **DIFF**: detection is unaffected (M1 flat as the instructions expect) but the trust series and `bc_trust_updates` are not produced for this arm. One-line change: keep updating the score, skip only setting `g_quarantined`. Retag. |
| AB8 | no quorum, f_unauth = 0, S3/S5 never fire | `--ab8_single_rsu=1`; report check R4 confirms S3 raw firings = 0 | OK |
| AB9 | single controller, no trust score, no SC-Revoke, compromise at p >= 33 % | `--ab9_no_isolation=1 --ab_compromise_model=1`, p in {40..100}, A1/A3, DO + CL; M5 undefined | OK (p = 0, 20 omitted: below the compromise point the arm equals the full arm by construction) |
| AB10 | controller-issued keys accept every proof; M1 (S1/S2), M11 | `--ab10_false_keys=1`, A1-A3, p >= 40, **DO only** | **DIFF**: M11 (UFCR) needs the CL twin. Add 12 CL jobs. |
| AB11 | key rotation off after revocation; x = steps after revocation | `--ab11_reuse_probe=1 --enable_key_rotation=0/1`, p 40 and 100, CL | OK (time axis comes from the event log) |
| AB12 | controller write access, retroactive legitimisation | `--ab12_legitimize=1`, A1/A3, p >= 40, DO + CL | OK |
| AB13 | static threshold calibrated once at the default speed; speeds, delays | **not run**: needs the static-threshold calibration and the v60/v140 traces | **MISSING** |

### 3.3 SOTA configurations

| Item | Status |
|---|---|
| Full PHANTOM | OK |
| B1 TAP (A1, A2), B2 SFTO-Guard (A3, A4), B3 FADE N/A | OK. Scored on their own alarm bit only (fixed 2026-10-10: LRAD score previously contained SFTO alarms in A3/A4). |
| **Lightweight PHANTOM** (OBU only, HMAC, no ML-DSA/STARK/LSTM/blockchain quarantine) | **MISSING**: no configuration defined or run. The pieces exist (`--enable_lrad_rsu=0`, `--enable_lstm_inference=0`, `--enable_quarantine=0`, `--disable_crypto=1`, HMAC tags always stamped by `lrad_hmac_tag_packet`); needs one defined flag set, a smoke, and one detection-only twin per full-arm job (129 for PHANTOM, 141 for VANGUARD-HF). |

## 4. VANGUARD-HF

### 4.1 Experiments

| # | Spec | Runner | Status |
|---|---|---|---|
| Exp 1 | p x {25, 50, 100} % forwarding intensity, S5-S8; M1, M3, M4, M6, M10, M11, M12 | as specified, DO + CL + adapted eFADE (DO) | OK (intensity changes attack volume: A5 p40 actions 57 / 112 / 362 at 25 / 50 / 100 %) |
| Exp 2 | six speeds, default p 60 % | six speeds, p = 40 | OK / ask (same 60 vs 40 point as PHANTOM) |
| Exp 3 | six N | six N, nested trace | OK |
| **Exp 4** | **six AOEI points, jointly selectivity and copy destination divergence d_div** | **targeting axis only, four points (10/25/75/100 %)** | **DIFF/MISSING: there is no d_div knob in the simulator.** Needs an HF attack parameter that moves the copy's destination relative to the authorised one, then six points. |
| Exp 5 | M1, M3, M4, M6 per variant | own runs | OK |

### 4.2 Ablations

| AB | Spec | Code | Status |
|---|---|---|---|
| AB1, AB7 | as PHANTOM | AB1 DO only (M4, M6 missing), AB7 freezes trust | **DIFF** as in 3.2 |
| AB3 | zeroed pi_hop column | offline, not run | MISSING |
| **AB4** | **b_hop from a direct policy-table lookup, same binary signal in the same place, no ZKP** | **`--enable_stark_hop=0` makes the hop check return "valid" unconditionally (`stark_verify_hop`: vacuous pass)**: the signal is removed, not substituted | **WRONG**: measures "no hop evidence" (an AB3-like loss), not "no proof". Needs `--ab4_hop_direct=1`: same comparison, no proof cost, next hop exposed and counted in M10. AB4 jobs (40) must be rerun. |
| AB6 | witness alerts do not penalise; witnesses and R_anom stay | `--enable_witness_mechanism=0`: no alert is submitted at all; R_anom firings identical (5,579 in both arms) | OK (stronger than the spec: alerts are not logged either, so M12 is undefined in the ablated arm) |
| AB5 | poisoned fraction 0..0.25 | offline, not run | MISSING |
| AB8, AB9, AB10, AB11, AB12 | as PHANTOM, CP variants S5/S7 for AB8/9/12 | as 3.2 | OK, AB10 DO only (same M11 note) |

### 4.3 SOTA configurations

Full + adapted eFADE OK. **Lightweight VANGUARD-HF MISSING** (HMAC only, no active HF detection; same flag set as 3.3).
**eFADE fires almost never**: a baseline that cannot fire
gives a hollow comparison (FADE decisions 1 / 11 / 1 / 10 at A5-A8, p40, against 387 / 3,851 / 400 / 2,768 attack actions). Needs a controlled check that the duplicate copy is counted at the duplicating node (the code increments
`fade_forwarded_count` for the copy; the receive side counter may also count it) before eFADE numbers are quoted.

## 5. Data checks that look like bugs or findings

| # | Observation | Verdict |
|---|---|---|
| 1 | PHANTOM Exp 3: benign PDR is 52 / 61 / 68 / 71 / **54** / 79 % for N = 100 / 160 / 220 / 280 / 340 / 400; A1/A2 attack actions at N = 340 are about half those at 280 and 400 (503 vs 804 / 1,248 and 4,405 vs 9,261 / 7,938) | **Open**: a traffic-generation property of the nested trace at N = 340 (also low in the benign run), not a detector effect. Exp 3 trends across N should not be read for A1/A2 until explained. Also: benign PDR 52-79 % means 20-50 % of packets are never delivered without any attack. |
| 2 | HF A7 witness alarms: 334-599 node-cycles on 14-19 RSUs that never act, A8: 0-2 | **Open**: the CP variant's witness alarms land on RSUs that do not act (accused node mapping for a compromised-controller reroute). This is what keeps A7's FPR at 0.05-0.16 once witness alarms count. |
| 3 | Closed-loop A4 containment relies on the hop-proof penalty charged inside D_RSU (`lrad.h`) | **Decision needed**: removing it (`--btmm_intended_only=1`) lowers A4 containment from 26/44 to 0/44; kept off. |
| 4 | Detection-only honest-quarantine counts are trust state, not an action | quote closed-loop counts only. |

## 6. Differences between the paper text and the run protocol (text must be updated)

| Paper text | Run |
|---|---|
| Exp 2 speeds {10, 60, 100, 140} | six speeds {10, 40, 70, 100, 130, 150} |
| Exp 3 N in {100, 150, 200} | six N up to 400 |
| Exp 4 four AOEI points | six points |
| "cycles 30 to 178", "ten second deduplicated blocks", "suspect rather than observer attribution" | scoring per RSU node-cycle on cycles 45-179 (event log), HF truth latched from the first action |
| PHANTOM results prose with old numbers (e.g. the 0.38 gap at p = 100) | numbers must be regenerated from the 9953b68 rerun |

## 7. Not specified identically between the two supervisor messages

| Item | Message 1 | Message 2 / directive | Used |
|---|---|---|---|
| Speeds | {10, 60, 100, 140} | {10, 40, 70, 100, 130, 150} | six (message 2) |
| N | {100, 200, 300, 400} | six equal steps | six |
| AOEI | 4 points | 6 points | PHANTOM six, VANGUARD four (d_div missing) |
| Seeds and run length (NEXUS) | 5 seeds, 300 s | single seed, 180 s (directive 2026-10-08, paper run protocol) | single seed, 181 s |

## 8. What I propose to do, in order

1. **AB4 hop substitute** (`--ab4_hop_direct`), rerun the 40 VANGUARD AB4 jobs. Small code change, retag.
2. **AB7 semantics** (trust keeps moving, only quarantine suppressed). Same retag. Rerun AB7 jobs of both papers (about 80).
3. Add the CL twins for AB1 (PHANTOM 20, VANGUARD 20) and AB10 (12 + 16).
4. Define and smoke the Lightweight configuration, add its jobs to both papers (about 270 detection-only runs).
5. d_div knob and the six-point Exp 4 for VANGUARD.
6. eFADE controlled check; N = 340 traffic anomaly; A7 witness attribution.
7. Offline AB2/AB3/AB5 once the 180 s training data exist.
8. AB13 calibration and traces.
9. Hydra and NEXUS: joint-attack mode (all eight variants concurrently), compromise and mobility switches, dwell window, Manhattan extract.

Items 1-2 change simulator behaviour only under their own flags, so the already-finished PHANTOM runs stay valid; the retag is formal and
only the affected arms are rerun. Nothing above changes a threshold or a baseline.
