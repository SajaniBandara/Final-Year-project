## Build 1 smoke (seeds 2 and 3, 181 s, build 8a8898e after five passes, LSTM off until the retrain)

### B1 / B2 detection only, A5-A8 p40: before (legacy inputs) -> after (no oracle, witness first failing hop, k = 2)
| variant | seed | M1 before | M1 after | DR before | DR after | FPR before | FPR after | FPR <= 5 % | FP sources after |
|---|---|---|---|---|---|---|---|---|---|
| S5 | 2 | 0.245 | 0.484 | 0.593 | 0.363 | 0.0865 | 0.0039 | PASS | {'S5': 33, 'FADE': 1} |
| S5 | 3 | 0.275 | 0.428 | 0.646 | 0.303 | 0.1206 | 0.0059 | PASS | {'S5': 50, 'FADE': 2} |
| S6 | 2 | 0.557 | 0.618 | 0.819 | 0.439 | 0.1484 | 0.0027 | PASS | {'S6': 20, 'WIT_DA': 2, 'FADE': 4} |
| S6 | 3 | 0.512 | 0.526 | 0.796 | 0.337 | 0.1666 | 0.0041 | PASS | {'S6': 30, 'WIT_DA': 2, 'FADE': 4} |
| S7 | 2 | 0.313 | 0.410 | 0.945 | 0.191 | 0.1441 | 0.0005 | PASS | {'S7': 4} |
| S7 | 3 | 0.367 | 0.348 | 0.979 | 0.141 | 0.1651 | 0.0006 | PASS | {'S7': 5} |
| S8 | 2 | 0.575 | 0.593 | 0.880 | 0.408 | 0.1268 | 0.0033 | PASS | {'S8': 26, 'WIT_DA': 2} |
| S8 | 3 | 0.544 | 0.532 | 0.885 | 0.330 | 0.1558 | 0.0026 | PASS | {'S8': 20, 'FADE': 2} |

### TP + FN unchanged by the fixes (same attack, before and after)
- S5 seed 2: TP+FN before 182, after 182 -> PASS
- S5 seed 3: TP+FN before 294, after 294 -> PASS
- S6 seed 2: TP+FN before 1339, after 1339 -> PASS
- S6 seed 3: TP+FN before 1307, after 1307 -> PASS
- S7 seed 2: TP+FN before 183, after 183 -> PASS
- S7 seed 3: TP+FN before 283, after 283 -> PASS
- S8 seed 2: TP+FN before 936, after 936 -> PASS
- S8 seed 3: TP+FN before 996, after 996 -> PASS

### Closed loop A5-A8 p40: honest vehicles quarantined and containment, before -> after
- S5 seed 2: honest 1.5 % -> 0.0 % (PASS); contained 96 % -> 0 %; M6 20.3 -> 21.1 ms
- S5 seed 3: honest 4.5 % -> 0.0 % (PASS); contained 96 % -> 0 %; M6 20.6 -> 20.5 ms
- S6 seed 2: honest 1.5 % -> 0.0 % (PASS); contained 44 % -> 10 %; M6 20.5 -> 21.1 ms
- S6 seed 3: honest 1.5 % -> 0.0 % (PASS); contained 45 % -> 10 %; M6 21.0 -> 21.7 ms
- S7 seed 2: honest 0.0 % -> 0.0 % (PASS); contained 100 % -> 0 %; M6 20.1 -> 19.7 ms
- S7 seed 3: honest 0.0 % -> 0.0 % (PASS); contained 100 % -> 0 %; M6 20.8 -> 21.2 ms
- S8 seed 2: honest 0.5 % -> 0.0 % (PASS); contained 49 % -> 10 %; M6 22.0 -> 22.4 ms
- S8 seed 3: honest 0.5 % -> 0.0 % (PASS); contained 48 % -> 5 %; M6 22.7 -> 21.1 ms

- A5 p100 CL seed 2: honest 0.0 % (PASS), contained 0 %
- A5 p100 CL seed 3: honest 0.0 % (PASS), contained 0 %
- NEXUS A5 N = 100 CL seed 2: honest 1.0 % (PASS), contained 0 %
- NEXUS A5 N = 100 CL seed 3: honest 1.0 % (PASS), contained 0 %
- NEXUS A6 N = 100 CL seed 2: honest 1.0 % (PASS), contained 1 %
- NEXUS A6 N = 100 CL seed 3: honest 1.0 % (PASS), contained 0 %

### With the old LSTM model (trained on the oracle features), detection only p40
- S5 seed 2: M1 0.362 DR 0.368 FPR 0.0127
- S5 seed 3: M1 0.368 DR 0.333 FPR 0.0144
- S6 seed 2: M1 0.634 DR 0.487 FPR 0.0073
- S6 seed 3: M1 0.532 DR 0.378 FPR 0.0100
- S7 seed 2: M1 0.186 DR 0.633 FPR 0.1432
- S7 seed 3: M1 0.258 DR 0.686 FPR 0.1435
- S8 seed 2: M1 0.650 DR 0.804 FPR 0.0820
- S8 seed 3: M1 0.557 DR 0.700 FPR 0.0877

### Decision item: penalties on one reporter (k = 1) against two (k = 2, as specified), closed loop
- S5 seed 2: k=2 honest 0.0 % contained 0 % | k=1 honest 5.5 % contained 56 %
- S5 seed 3: k=2 honest 0.0 % contained 0 % | k=1 honest 5.0 % contained 70 %
- S6 seed 2: k=2 honest 0.0 % contained 10 % | k=1 honest 3.0 % contained 55 %
- S6 seed 3: k=2 honest 0.0 % contained 10 % | k=1 honest 2.5 % contained 59 %
- S7 seed 2: k=2 honest 0.0 % contained 0 % | k=1 honest 0.0 % contained 38 %
- S7 seed 3: k=2 honest 0.0 % contained 0 % | k=1 honest 0.0 % contained 42 %
- S8 seed 2: k=2 honest 0.0 % contained 10 % | k=1 honest 3.5 % contained 52 %
- S8 seed 3: k=2 honest 0.0 % contained 5 % | k=1 honest 1.0 % contained 51 %
- S5 p100 seed 2: k=1 honest 6.0 % contained 46 %
- S5 p100 seed 3: k=1 honest 6.0 % contained 46 %

### B3 AB1 against Full on HF (latency M6, M1, M3, M4), detection only and closed loop
- S5 seed 2: M1 full 0.484 vs AB1 0.472 (AB1 not above); M6 DO 21.10 vs 20.19 ms; CL M3 0.716 vs 0.661, M4 0 vs 0
- S5 seed 3: M1 full 0.428 vs AB1 0.501 (AB1 ABOVE); M6 DO 20.48 vs 20.14 ms; CL M3 0.626 vs 0.608, M4 0 vs 0
- S6 seed 2: M1 full 0.618 vs AB1 0.596 (AB1 not above); M6 DO 21.78 vs 22.27 ms; CL M3 0.529 vs 0.451, M4 38704 vs 45498
- S6 seed 3: M1 full 0.526 vs AB1 0.524 (AB1 not above); M6 DO 22.24 vs 22.49 ms; CL M3 0.593 vs 0.577, M4 54482 vs 42988
- S7 seed 2: M1 full 0.410 vs AB1 0.386 (AB1 not above); M6 DO 19.72 vs 20.73 ms; CL M3 0.242 vs 0.202, M4 0 vs 0
- S7 seed 3: M1 full 0.348 vs AB1 0.400 (AB1 ABOVE); M6 DO 21.23 vs 19.95 ms; CL M3 0.217 vs 0.217, M4 0 vs 0
- S8 seed 2: M1 full 0.593 vs AB1 0.569 (AB1 not above); M6 DO 21.68 vs 23.53 ms; CL M3 0.102 vs 0.118, M4 61779 vs 54268
- S8 seed 3: M1 full 0.532 vs AB1 0.519 (AB1 not above); M6 DO 21.96 vs 23.27 ms; CL M3 0.107 vs 0.107, M4 77140 vs 78267

### B2 AB6 against Full, A7 and A8 (M1)
- S7 seed 2: Full 0.410 vs AB6 0.410 -> FAIL (AB6 not below)
- S7 seed 3: Full 0.348 vs AB6 0.348 -> FAIL (AB6 not below)
- S8 seed 2: Full 0.593 vs AB6 0.592 -> PASS (AB6 below)
- S8 seed 3: Full 0.532 vs AB6 0.529 -> PASS (AB6 below)

### B4 M7 per arm and B5 M11 (closed loop, A1 / A3 p40)
- A1 seed 2: full: M7 209427 B, M10 ts 0, FlowMods issued 2816 / blocked 2816 / legitimised 0 | ab4: M7 107027 B, M10 ts 14383, FlowMods issued 2816 / blocked 2816 / legitimised 0 | ab8: M7 209427 B, M10 ts 0, FlowMods issued 5440 / blocked 0 / legitimised 0 | ab12: M7 209427 B, M10 ts 0, FlowMods issued 5440 / blocked 0 / legitimised 5440
- A1 seed 3: full: M7 209427 B, M10 ts 0, FlowMods issued 2816 / blocked 2816 / legitimised 0 | ab4: M7 107027 B, M10 ts 14049, FlowMods issued 2816 / blocked 2816 / legitimised 0 | ab8: M7 209427 B, M10 ts 0, FlowMods issued 5440 / blocked 0 / legitimised 0 | ab12: M7 209427 B, M10 ts 0, FlowMods issued 5440 / blocked 0 / legitimised 5440
- A3 seed 2: full: M7 209427 B, M10 ts 0, FlowMods issued 2816 / blocked 2816 / legitimised 0 | ab4: M7 107027 B, M10 ts 15332, FlowMods issued 2816 / blocked 2816 / legitimised 0 | ab8: M7 209427 B, M10 ts 0, FlowMods issued 5440 / blocked 0 / legitimised 0 | ab12: M7 209427 B, M10 ts 0, FlowMods issued 5440 / blocked 0 / legitimised 5440
- A3 seed 3: full: M7 209427 B, M10 ts 0, FlowMods issued 2816 / blocked 2816 / legitimised 0 | ab4: M7 107027 B, M10 ts 14314, FlowMods issued 2816 / blocked 2816 / legitimised 0 | ab8: M7 209427 B, M10 ts 0, FlowMods issued 5440 / blocked 0 / legitimised 0 | ab12: M7 209427 B, M10 ts 0, FlowMods issued 5440 / blocked 0 / legitimised 5440

- M11 scaling A1 p20 seed 2: poisoned FlowMods issued 96, blocked 96, UFCR 100 %
- M11 scaling A1 p60 seed 2: poisoned FlowMods issued 2816, blocked 2816, UFCR 100 %
- M11 scaling A1 p100 seed 2: poisoned FlowMods issued 10880, blocked 10880, UFCR 100 %
