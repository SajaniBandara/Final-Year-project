## Build 1 smoke (seeds 2 and 3, 181 s, build 63951a0, LSTM off until the retrain)

### B1 / B2 detection only, A5-A8 p40: before (legacy inputs) -> after (no oracle, witness first failing hop, k = 2)
| variant | seed | M1 before | M1 after | DR before | DR after | FPR before | FPR after | TP+FN before | TP+FN after | FPR <= 5 % | FP sources after |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S5 | 2 | 0.245 | 0.484 | 0.593 | 0.363 | 0.0865 | 0.0039 | 0 | | PASS | {'S5': 33, 'WIT_DA': 23, 'FADE': 1} |
| S5 | 3 | 0.275 | 0.428 | 0.646 | 0.303 | 0.1206 | 0.0059 | 0 | | PASS | {'S5': 50, 'WIT_DA': 31, 'FADE': 2} |
| S6 | 2 | 0.557 | 0.618 | 0.819 | 0.439 | 0.1484 | 0.0027 | 0 | | PASS | {'S6': 20, 'WIT_DA': 11, 'FADE': 4} |
| S6 | 3 | 0.512 | 0.526 | 0.796 | 0.337 | 0.1666 | 0.0041 | 0 | | PASS | {'S6': 30, 'WIT_DA': 16, 'FADE': 4} |
| S7 | 2 | 0.313 | 0.186 | 0.945 | 0.669 | 0.1441 | 0.1570 | 0 | | FAIL | {'S7': 5, 'WIT_DA': 1340, 'FADE': 38} |
| S7 | 3 | 0.367 | 0.255 | 0.979 | 0.719 | 0.1651 | 0.1580 | 0 | | FAIL | {'S7': 2, 'WIT_DA': 1332, 'FADE': 41} |
| S8 | 2 | 0.575 | 0.629 | 0.880 | 0.790 | 0.1268 | 0.0896 | 0 | | FAIL | {'S8': 33, 'WIT_DA': 647, 'FADE': 79} |
| S8 | 3 | 0.544 | 0.563 | 0.885 | 0.732 | 0.1558 | 0.0994 | 0 | | FAIL | {'S8': 23, 'WIT_DA': 729, 'FADE': 65} |

### TP + FN unchanged by the fixes (same attack, before and after)
- S5 seed 2: TP+FN before 182, after 182 -> PASS
- S5 seed 3: TP+FN before 294, after 294 -> PASS
- S6 seed 2: TP+FN before 1339, after 1339 -> PASS
- S6 seed 3: TP+FN before 1307, after 1307 -> PASS
- S7 seed 2: TP+FN before 183, after 163 -> differs by -20
- S7 seed 3: TP+FN before 283, after 267 -> differs by -16
- S8 seed 2: TP+FN before 936, after 1283 -> differs by 347
- S8 seed 3: TP+FN before 996, after 1232 -> differs by 236

### Closed loop A5-A8 p40: honest vehicles quarantined and containment, before -> after
- S5 seed 2: honest 1.5 % -> 0.0 % (PASS); contained 96 % -> 93 %; M6 20.3 -> 19.5 ms
- S5 seed 3: honest 4.5 % -> 0.0 % (PASS); contained 96 % -> 89 %; M6 20.6 -> 20.3 ms
- S6 seed 2: honest 1.5 % -> 0.0 % (PASS); contained 44 % -> 33 %; M6 20.5 -> 19.8 ms
- S6 seed 3: honest 1.5 % -> 0.0 % (PASS); contained 45 % -> 33 %; M6 21.0 -> 20.7 ms
- S7 seed 2: honest 0.0 % -> 0.0 % (PASS); contained 100 % -> 88 %; M6 20.1 -> 19.5 ms
- S7 seed 3: honest 0.0 % -> 0.0 % (PASS); contained 100 % -> 92 %; M6 20.8 -> 20.9 ms
- S8 seed 2: honest 0.5 % -> 0.0 % (PASS); contained 49 % -> 34 %; M6 22.0 -> 20.6 ms
- S8 seed 3: honest 0.5 % -> 0.0 % (PASS); contained 48 % -> 35 %; M6 22.7 -> 19.8 ms

- A5 p100 CL seed 2: honest 0.0 % (PASS), contained 58 %
- A5 p100 CL seed 3: honest 0.0 % (PASS), contained 60 %
- NEXUS A5 N = 100 CL seed 2: honest 1.0 % (PASS), contained 96 %
- NEXUS A5 N = 100 CL seed 3: honest 1.0 % (PASS), contained 89 %
- NEXUS A6 N = 100 CL seed 2: honest 0.0 % (PASS), contained 55 %
- NEXUS A6 N = 100 CL seed 3: honest 1.0 % (PASS), contained 51 %

### With the old LSTM model (trained on the oracle features), detection only p40
- S5 seed 2: M1 0.362 DR 0.368 FPR 0.0127
- S5 seed 3: M1 0.368 DR 0.333 FPR 0.0144
- S6 seed 2: M1 0.634 DR 0.487 FPR 0.0073
- S6 seed 3: M1 0.532 DR 0.378 FPR 0.0100
- S7 seed 2: M1 0.186 DR 0.633 FPR 0.1432
- S7 seed 3: M1 0.258 DR 0.686 FPR 0.1435
- S8 seed 2: M1 0.650 DR 0.804 FPR 0.0820
- S8 seed 3: M1 0.557 DR 0.700 FPR 0.0877

### B3 AB1 against Full on HF (latency M6, M1, M3, M4), detection only and closed loop
- S5 seed 2: M1 full 0.484 vs AB1 0.472 (AB1 not above); M6 DO 21.10 vs 20.19 ms; CL M3 0.562 vs 0.484, M4 6451 vs 13539
- S5 seed 3: M1 full 0.428 vs AB1 0.501 (AB1 ABOVE); M6 DO 20.48 vs 20.14 ms; CL M3 0.583 vs 0.577, M4 22005 vs 3081
- S6 seed 2: M1 full 0.618 vs AB1 0.596 (AB1 not above); M6 DO 21.78 vs 22.27 ms; CL M3 0.410 vs 0.573, M4 14893 vs 9427
- S6 seed 3: M1 full 0.526 vs AB1 0.524 (AB1 not above); M6 DO 22.24 vs 22.49 ms; CL M3 0.566 vs 0.436, M4 12768 vs 12255
- S7 seed 2: M1 full 0.186 vs AB1 0.210 (AB1 ABOVE); M6 DO 20.42 vs 19.78 ms; CL M3 0.957 vs 0.954, M4 4587 vs 40664
- S7 seed 3: M1 full 0.255 vs AB1 0.248 (AB1 not above); M6 DO 20.76 vs 20.22 ms; CL M3 0.991 vs 0.964, M4 23141 vs 14008
- S8 seed 2: M1 full 0.629 vs AB1 0.602 (AB1 not above); M6 DO 21.53 vs 22.11 ms; CL M3 0.179 vs 0.170, M4 12168 vs 6727
- S8 seed 3: M1 full 0.563 vs AB1 0.575 (AB1 ABOVE); M6 DO 20.92 vs 20.08 ms; CL M3 0.161 vs 0.181, M4 13318 vs 13348

### B2 AB6 against Full, A7 and A8 (M1)
- S7 seed 2: Full 0.186 vs AB6 0.436 -> FAIL (AB6 not below)
- S7 seed 3: Full 0.255 vs AB6 0.331 -> FAIL (AB6 not below)
- S8 seed 2: Full 0.629 vs AB6 0.597 -> PASS (AB6 below)
- S8 seed 3: Full 0.563 vs AB6 0.551 -> PASS (AB6 below)

### B4 M7 per arm and B5 M11 (closed loop, A1 / A3 p40)
- A1 seed 2: full: M7 209427 B, M10 ts 0, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab4: M7 107027 B, M10 ts 14383, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab8: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series | ab12: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series
- A1 seed 3: full: M7 209427 B, M10 ts 0, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab4: M7 107027 B, M10 ts 14049, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab8: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series | ab12: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series
- A3 seed 2: full: M7 209427 B, M10 ts 0, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab4: M7 107027 B, M10 ts 15332, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab8: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series | ab12: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series
- A3 seed 3: full: M7 209427 B, M10 ts 0, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab4: M7 107027 B, M10 ts 14314, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab8: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series | ab12: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series

- M11 scaling A1 p20: UFCR 100 ; poisoned FlowMods issued (ufcr_unauth_total) 
- M11 scaling A1 p60: UFCR 100 ; poisoned FlowMods issued (ufcr_unauth_total) 
- M11 scaling A1 p100: UFCR 100 ; poisoned FlowMods issued (ufcr_unauth_total) 
