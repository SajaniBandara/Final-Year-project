# Experiment verification against the four-paper instructions, second pass (2026-10-11)

Written for: the supervisor. Supersedes `EXPERIMENT_VERIFICATION_2026-10-10.md`. Method: each instruction item was compared with (a) the job list
the runners actually launch (`scripts/rerun_phantom.py`, `scripts/rerun_vanguard.py`), (b) the simulator code behind the flag, and (c) the
output columns of the finished runs. Evidence for the ablation mechanisms comes from the PHANTOM closed-loop runs at p = 60 (table in section 6).

Legend: **OK** implemented and observed in the outputs; **DIFF** runs but differs from the instruction; **MISSING** not built or not run.

## 1. Summary

| Paper | Experiments | Ablations | SOTA configurations |
|---|---|---|---|
| PHANTOM | Exp 1-5 OK; Exp 2 now at p = 60 % | AB4, AB7, AB8, AB9, AB10, AB11, AB12 OK; AB1 DIFF (local hold off); AB13 DIFF (3 speeds); AB2, AB3, AB5 MISSING | Full, TAP, SFTO OK; Lightweight DIFF (no local hold) |
| VANGUARD-HF | Exp 1, 2, 3, 5 OK; Exp 4 OK on six points (knob added); witness runs with f = 1, W = 10 s | AB1, AB4, AB6, AB7 OK; **AB8, AB9, AB10, AB11, AB12 DIFF: no controller is ever compromised in S5/S7 runs**; AB2, AB3, AB5 MISSING | Full OK; eFADE DIFF (static path); Lightweight DIFF |
| Hydra | none | n/a | MISSING (joint mode) |
| NEXUS | none | N3 No-Crypto, No-LSTM substitutes MISSING; No-ZeroTrust assemblable from existing flags | MISSING (joint mode) |

## 2. Instruction-by-instruction

### 2.1 Preliminary rule: a substitute must produce the same output format

| Ablation | Substitute in the code | Same format? |
|---|---|---|
| AB4 PHANTOM (pi_delay) | `--ab4_direct_compare`: plain comparison, same b_delay, raw timestamps counted in `m10_raw_ts_exposed` | OK |
| AB4 VANGUARD (pi_hop) | `--ab4_hop_direct` (new): direct next-hop lookup, same b_hop, exposure counted in `m10_next_hop_exposed`. Check run: identical M1, DR, FPR, TP+FN and trust to the full arm | OK (was a vacuous pass until 2026-10-11) |
| AB7 | `--enable_quarantine=0`: trust updates and logs unchanged (1,114 identical rows), only the T_min decision suppressed | OK (was frozen trust until 2026-10-11) |
| AB8 | `--ab8_single_rsu`: first RSU commits, f_unauth forced 0; S3 raw firings 0 verified by assertion R4 | OK |
| AB9 | `--ab9_no_isolation`: no revoke, no failover; closed loop shows failover events 0 against 2 in the full arm | OK |
| AB10 | `--ab10_false_keys`: invalid proofs accepted at RSUs of compromised controllers (38-59 k of 144-147 k invalid proofs at p = 60) | OK, bounded by how many controllers are compromised |
| AB11 | `--enable_key_rotation=0`: revoked key material still accepted: accepted/attempted 27/27 per step and 3,746/3,746 after step 5, against 0 with rotation | OK |
| AB12 | `--ab12_legitimize`: UFCR 100 -> 0, 179 of 179 unauthorised FlowMods legitimised | OK |
| AB1 | `--enable_lrad_obu=0` | DIFF, see 3.1 |
| AB13 | `--s1_static_threshold`: fixed cutoff 24.578 ms | DIFF, see 3.2 |
| AB2, AB3, AB5 | offline retrains | MISSING |

### 2.2 PHANTOM experiments

| # | Instruction | What runs | Status |
|---|---|---|---|
| Exp 1 | p in {0..100} x {1.1, 2, 4} x Delta_max (50 ms: 55, 100, 200 ms), S1-S4; M1, M2, M4, M6, M10, M11 | p {20..100} plus one benign anchor, delays 25/55/100/200 ms, DO + CL, TAP on A1/A2, SFTO inside A3/A4 | OK (25 ms is an extra near-threshold level) |
| Exp 2 | six speeds, default p = 60 %, SUMO speedFactor 1.0 | six looped speed traces, **p = 60** since 2026-10-11 | OK |
| Exp 3 | N = 100, 160, ..., 400 at p = 40 % | six N on one nested trace | OK; data flag: benign PDR dips at N = 340 |
| Exp 4 | six AOEI points, selectivity only | six ratios; A3/A4 have no selectivity knob and run once | OK |
| Exp 5 | M1, M2, M4, M6 per variant, B3 N/A | own runs, p = 40 | OK |

### 2.3 PHANTOM ablations: sweep grid

| AB | Instruction x | What runs | Status |
|---|---|---|---|
| AB1, AB4, AB7, AB8, AB12 | p in {0, 20..100} | p in {20..100}; p = 0 is the benign anchor (no positives: M1 undefined) | OK, p = 0 omitted by design |
| AB9, AB10 | p in {0..100} | p in {40..100} (compromise starts at 33 %, so p = 0 and 20 equal the full arm by construction) | OK, state it |
| AB11 | six steps after revocation, p = 40 | steps 0-5 from the event log, p = 40 and 100 | OK |
| AB13 | six speeds {10, 40, 70, 100, 130, 150} | **three speeds {10, 60, 140} x delays {18, 21, 25} ms** (the earlier supervisor note) | **DIFF**: 18 jobs; extending to six speeds is 18 more |
| AB2, AB3, AB5 | retrains | not run | MISSING |

## 3. Differences that change what is measured

### 3.1 Local forwarding suspension (HOLD_FORWARD) is off in every run

The PHANTOM instructions say the full system suspends forwarding of a flagged flow at the OBU (eq:local_quarantine) and that AB1 removes it, and the
Lightweight configuration lists it as one of its three actions. The simulator ships it default-off (`--enable_local_quarantine=0`, "changes all
delivery metrics") and no runner turns it on. Consequences: AB1 measures only the loss of the OBU escalation, not of the suspension, and Lightweight
has S1/S2-partial detection but no local action, so its M6 and M4 do not carry the mechanism the instruction credits to it.
Proposal: keep the frozen runs, add a with/without pair at the Exp 5 default point (A1, A2, p = 40, full and AB1, `--enable_local_quarantine=1`, 4 + 4
runs) to quantify it, and let the supervisor decide whether final tables switch it on (a full rerun).

### 3.2 AB13 grid and speeds

Static cutoff calibrated once on a benign 60 km/h run: median of S1's own computed threshold, 24.578 ms (84,999 samples, p5 12.4, p95 36.7). The
instruction asks for six speeds; the run has three. Both statements exist in the supervisor's messages; this is the narrower one.

### 3.3 VANGUARD-HF control-plane variants never compromise a controller

AB8, AB9, AB10, AB11 and AB12 act through the compromised-controller ladder (1, 2, 3, 4 controllers at p < 33, >= 33, >= 66, 100). The ladder is set
by the PHANTOM variants A1 and A3 only. For A5 and A7 `CTRLC` is 0 for every controller at every p, so these ablations have nothing to act on and
come out equal to the full arm (this is the R4 failure in the VANGUARD report). The instruction says "controller compromised automatically at
p >= 33 % per the attacker allocation rule" and applies the ablations to S5-S8. Fix needed: apply the same allocation to the HF control-plane
variants (a decision on the HF attack model, then a rerun of AB8-AB12 for A5/A7, about 70 jobs). Not done.

### 3.4 AB8 variant coverage

Instruction: apply to S5-S8; the runner uses the control-plane variants only (S5, S7), since DP variants issue no FlowMod to endorse. State this.

### 3.5 eFADE (the FADE baseline)

The monitored path is derived once from the greedy delta path and never refreshed, so eFADE observes few of the nodes attackers use: 1-11
decisions against 387-3,851 attack actions in the p = 40 runs. FADE installs measurement rules along the current path, so a refreshed path is the
faithful adaptation, not tuning. Decision needed before eFADE rows are quoted.

## 4. Not built

| Item | Needed |
|---|---|
| Joint concurrent mode (Hydra experiment, NEXUS N1-N3) | attack setup, labels, per-variant matrices, TCAM/HF declaration for eight variants at once (about 220 single-variant references); only the detector guards (`variant_active`) exist |
| Hydra dwell window w = 2R/s, compromise and mobility switches | simulator change |
| NEXUS No-Crypto | HMAC for all nodes with ML-DSA/STARK off and both direct comparisons on: the two substitutes exist (`--ab4_direct_compare`, `--ab4_hop_direct`), the "no ML-DSA but keys kept" switch does not |
| NEXUS No-LSTM | the per-feature p99 detector with uniform broadcast and the TCAM gate; today `--enable_lstm_inference=0` only removes the LSTM |
| NEXUS No-ZeroTrust | assemblable: `--ab9_no_isolation --ab10_false_keys --ab12_legitimize --ab_compromise_model` |
| Offline AB2, AB3, AB5 | the existing scripts train and score the reconstruction path; the final detector is the classification head |
| Manhattan | trace ready (`nexus/MANHATTAN_TRACE_2026-10-11.md`); the LA-frozen head gives FPR 0.168 there |

## 5. Data observations that must not be read as results yet

| Observation | Status |
|---|---|
| PDR non-monotone in N (benign 52, 61, 68, 71, **54**, 79 %) | open: traffic-generation property of the nested trace |
| A7 witness alarms on RSUs that never act (334-599 node-cycles) | open: attribution of the control-plane reroute copy |
| Honest quarantines: PHANTOM A1-A4 closed loop 0-0.6 %; VANGUARD A5/A6 closed loop 27-35 % of vehicles, dominant cause the hop-proof penalty at the D_RSU BTMM site | needs the supervisor's ruling (also what contains A4) |

## 6. Mechanism evidence, PHANTOM closed loop, p = 60

| Arm | Failover events | UFCR % | Unauth. FlowMods legitimised | Contained by quarantine / revocation | Uncontained |
|---|---|---|---|---|---|
| A1 full | 2 | 100 | 0 | 9 / 9 | 0 |
| A1 AB7 | 2 | 100 | 0 | **0** / 19 | 0 |
| A1 AB8 | 0 | **0** | 0 | 26 / 0 | 1 |
| A1 AB9 | **0** | 100 | 0 | 26 / 0 | 1 |
| A1 AB12 | 0 | 0 | **179** | 26 / 0 | 1 |
| A3 full | 2 | 100 | 0 | 0 / 32 | 0 |
| A3 AB8 | 0 | 0 | 0 | 25 / 0 | 7 |

Every ablated arm moves exactly the quantity the instruction names, and nothing else moves (AB7 changes only how attackers are contained).
