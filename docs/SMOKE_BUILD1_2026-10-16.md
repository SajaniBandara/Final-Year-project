## Build 1 smoke (seeds 2 and 3, 181 s, build 63951a0, LSTM off until the retrain)

### B1 / B2 detection only, A5-A8 p40: before (legacy inputs) -> after (no oracle, witness first failing hop, k = 2)
| variant | seed | M1 before | M1 after | DR before | DR after | FPR before | FPR after | TP+FN before | TP+FN after | FPR <= 5 % | FP sources after |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S5 | 2 | 0.245 | 0.366 | 0.593 | 0.368 | 0.0865 | 0.0123 | 0 | | PASS | {'S5': 105, 'WIT_DA': 72, 'FADE': 7} |
| S5 | 3 | 0.275 | 0.375 | 0.646 | 0.333 | 0.1206 | 0.0136 | 0 | | PASS | {'S5': 114, 'WIT_DA': 64, 'FADE': 5} |
| S6 | 2 | 0.557 | 0.612 | 0.819 | 0.458 | 0.1484 | 0.0072 | 0 | | PASS | {'S6': 53, 'WIT_DA': 31, 'FADE': 9} |
| S6 | 3 | 0.512 | 0.516 | 0.796 | 0.357 | 0.1666 | 0.0095 | 0 | | PASS | {'S6': 70, 'WIT_DA': 35, 'FADE': 8} |
| S7 | 2 | 0.313 | 0.186 | 0.945 | 0.633 | 0.1441 | 0.1432 | 0 | | FAIL | {'S7': 7, 'WIT_DA': 1220, 'FADE': 41} |
| S7 | 3 | 0.367 | 0.256 | 0.979 | 0.682 | 0.1651 | 0.1435 | 0 | | FAIL | {'S7': 8, 'WIT_DA': 1205, 'FADE': 37} |
| S8 | 2 | 0.575 | 0.639 | 0.880 | 0.789 | 0.1268 | 0.0820 | 0 | | FAIL | {'S8': 47, 'WIT_DA': 586, 'FADE': 73} |
| S8 | 3 | 0.544 | 0.548 | 0.885 | 0.688 | 0.1558 | 0.0877 | 0 | | FAIL | {'S8': 51, 'WIT_DA': 627, 'FADE': 57} |

### TP + FN unchanged by the fixes (same attack, before and after)
- S5 seed 2: TP+FN before 182, after 182 -> PASS
- S5 seed 3: TP+FN before 294, after 294 -> PASS
- S6 seed 2: TP+FN before 1339, after 1339 -> PASS
- S6 seed 3: TP+FN before 1307, after 1307 -> PASS
- S7 seed 2: TP+FN before 183, after 166 -> differs by -17
- S7 seed 3: TP+FN before 283, after 274 -> differs by -9
- S8 seed 2: TP+FN before 936, after 1239 -> differs by 303
- S8 seed 3: TP+FN before 996, after 1178 -> differs by 182

### Closed loop A5-A8 p40: honest vehicles quarantined and containment, before -> after
- S5 seed 2: honest 1.5 % -> 0.5 % (PASS); contained 96 % -> 93 %; M6 20.3 -> 19.6 ms
- S5 seed 3: honest 4.5 % -> 0.0 % (PASS); contained 96 % -> 89 %; M6 20.6 -> 20.3 ms
- S6 seed 2: honest 1.5 % -> 0.0 % (PASS); contained 44 % -> 33 %; M6 20.5 -> 21.0 ms
- S6 seed 3: honest 1.5 % -> 0.0 % (PASS); contained 45 % -> 36 %; M6 21.0 -> 20.3 ms
- S7 seed 2: honest 0.0 % -> 0.0 % (PASS); contained 100 % -> 88 %; M6 20.1 -> 20.0 ms
- S7 seed 3: honest 0.0 % -> 0.0 % (PASS); contained 100 % -> 88 %; M6 20.8 -> 20.0 ms
- S8 seed 2: honest 0.5 % -> 0.0 % (PASS); contained 49 % -> 31 %; M6 22.0 -> 20.2 ms
- S8 seed 3: honest 0.5 % -> 0.0 % (PASS); contained 48 % -> 33 %; M6 22.7 -> 20.7 ms

- A5 p100 CL seed 2: honest 0.0 % (PASS), contained 58 %
- A5 p100 CL seed 3: honest 0.0 % (PASS), contained 60 %
- NEXUS A5 N = 100 CL seed 2: honest 1.0 % (PASS), contained 93 %
- NEXUS A5 N = 100 CL seed 3: honest 0.0 % (PASS), contained 93 %
- NEXUS A6 N = 100 CL seed 2: honest 0.0 % (PASS), contained 54 %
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
- S5 seed 2: M1 full 0.366 vs AB1 0.398 (AB1 ABOVE); M6 DO 21.10 vs 20.19 ms; CL M3 0.383 vs 0.411, M4 6451 vs 13539
- S5 seed 3: M1 full 0.375 vs AB1 0.436 (AB1 ABOVE); M6 DO 20.48 vs 20.14 ms; CL M3 0.447 vs 0.393, M4 22119 vs 3481
- S6 seed 2: M1 full 0.612 vs AB1 0.584 (AB1 not above); M6 DO 21.78 vs 22.27 ms; CL M3 0.330 vs 0.339, M4 14291 vs 12089
- S6 seed 3: M1 full 0.516 vs AB1 0.514 (AB1 not above); M6 DO 22.24 vs 22.49 ms; CL M3 0.312 vs 0.365, M4 16764 vs 15483
- S7 seed 2: M1 full 0.186 vs AB1 0.197 (AB1 ABOVE); M6 DO 20.69 vs 20.61 ms; CL M3 0.898 vs 0.905, M4 6250 vs 27335
- S7 seed 3: M1 full 0.256 vs AB1 0.253 (AB1 not above); M6 DO 20.55 vs 20.62 ms; CL M3 0.948 vs 0.922, M4 3150 vs 5535
- S8 seed 2: M1 full 0.639 vs AB1 0.599 (AB1 not above); M6 DO 21.35 vs 21.73 ms; CL M3 0.137 vs 0.138, M4 6619 vs 9470
- S8 seed 3: M1 full 0.548 vs AB1 0.557 (AB1 ABOVE); M6 DO 21.12 vs 20.95 ms; CL M3 0.240 vs 0.163, M4 10711 vs 16437

### B2 AB6 against Full, A7 and A8 (M1)
- S7 seed 2: Full 0.186 vs AB6 0.425 -> FAIL (AB6 not below)
- S7 seed 3: Full 0.256 vs AB6 0.324 -> FAIL (AB6 not below)
- S8 seed 2: Full 0.639 vs AB6 0.608 -> PASS (AB6 below)
- S8 seed 3: Full 0.548 vs AB6 0.528 -> PASS (AB6 below)

### B4 M7 per arm and B5 M11 (closed loop, A1 / A3 p40)
- A1 seed 2: full: M7 209427 B, M10 ts 0, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab4: M7 107027 B, M10 ts 14383, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab8: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series | ab12: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series
- A1 seed 3: full: M7 209427 B, M10 ts 0, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab4: M7 107027 B, M10 ts 14049, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab8: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series | ab12: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series
- A3 seed 2: full: M7 209427 B, M10 ts 0, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab4: M7 107027 B, M10 ts 15332, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab8: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series | ab12: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series
- A3 seed 3: full: M7 209427 B, M10 ts 0, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab4: M7 107027 B, M10 ts 14314, M11 UFCR 1.000, FlowMods issued/blocked: see series | ab8: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series | ab12: M7 209427 B, M10 ts 0, M11 UFCR 0.000, FlowMods issued/blocked: see series

- M11 scaling A1 p20: UFCR 100 ; poisoned FlowMods issued (ufcr_unauth_total) 
- M11 scaling A1 p60: UFCR 100 ; poisoned FlowMods issued (ufcr_unauth_total) 
- M11 scaling A1 p100: UFCR 100 ; poisoned FlowMods issued (ufcr_unauth_total) 
