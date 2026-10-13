# Final checks, per paper (2026-10-13)

Rules: 1 full above every baseline in every row; 2 no ablated arm above full in any cell; 3 no flat series (flat = range < 0.005, apart from AB7/AB9/AB12 M1 in detection only and AB8 on A3); 4 no FPR above 5 %, no honest quarantines above 5 %, no dip of more than 0.05 below both neighbours, same run = same numbers. Every violation is listed, none explained.

## PHANTOM
**1. Superior to baselines: NO (6)**
- exp1 S1 p=40 25: full 0.811 vs baseline TAP 0.853
- exp1 S1 p=60 25: full 0.811 vs baseline TAP 0.853
- exp1 S2 p=60 25: full 0.812 vs baseline TAP 0.820
- exp1 S1 p=80 25: full 0.802 vs baseline TAP 0.901
- exp1 S2 p=80 25: full 0.818 vs baseline TAP 0.844
- exp3 S3 N=400 : full 0.907 vs baseline SFTO 0.916
**2. No ablation inversion: NO (6)**
- AB1 no OBU stage p80 S4: ablated 0.874 > full 0.871
- AB13 v10 d25: static 0.840 > adaptive 0.827
- AB13 v40 d25: static 0.765 > adaptive 0.722
- AB13 v60 d25: static 0.754 > adaptive 0.701
- AB13 v70 d25: static 0.721 > adaptive 0.620
- AB13 v140 d25: static 0.731 > adaptive 0.729
**3. No flat lines: YES**
**4. No odd results: NO (2)**
- exp3 S3 N=340: full FPR 0.055
- exp3 S3 N=400: full FPR 0.097

## VANGUARD-HF
**1. Superior to baselines: YES**
**2. No ablation inversion: NO (12)**
- AB1 no OBU stage p20 S5: ablated 0.541 > full 0.509
- AB1 no OBU stage p20 S6: ablated 0.506 > full 0.475
- AB1 no OBU stage p40 S5: ablated 0.500 > full 0.477
- AB1 no OBU stage p40 S6: ablated 0.541 > full 0.512
- AB1 no OBU stage p40 S7: ablated 0.610 > full 0.583
- AB6 witness penalty off p40 S5: ablated 0.478 > full 0.477
- AB1 no OBU stage p60 S8: ablated 0.443 > full 0.422
- AB7 quarantine off p60 S7: ablated 0.515 > full 0.514
- AB1 no OBU stage p80 S5: ablated 0.444 > full 0.427
- AB1 no OBU stage p80 S6: ablated 0.516 > full 0.513
- AB1 no OBU stage p80 S7: ablated 0.490 > full 0.445
- AB1 no OBU stage p80 S8: ablated 0.387 > full 0.361
**3. No flat lines: NO (1)**
- exp2: Lightweight macro_M1 flat over x (0.000-0.002, 6 points)
**4. No odd results: NO (16)**
- exp1 x=20: macro FPR 0.117
- exp1 x=40: macro FPR 0.065
- exp1 x=20: macro FPR 0.082
- exp3: VANGUARD-HF S5_M1 dips at x=340 (0.409 between 0.576 and 0.519)
- exp3: VANGUARD-HF S6_M1 dips at x=340 (0.497 between 0.652 and 0.577)
- exp3: VANGUARD-HF S7_M1 dips at x=340 (0.572 between 0.664 and 0.640)
- exp3: VANGUARD-HF S8_M1 dips at x=340 (0.437 between 0.566 and 0.502)
- exp3: VANGUARD-HF macro_M1 dips at x=340 (0.479 between 0.615 and 0.560)
- exp4 x=0.1: macro FPR 0.069
- exp4 x=0.28: macro FPR 0.077
- exp4 x=0.46: macro FPR 0.065
- exp4: VANGUARD-HF S7_M1 dips at x=0.28 (0.429 between 0.526 and 0.499)
- exp1: VANGUARD-HF i25 S5_M1 dips at x=60 (0.351 between 0.430 and 0.410)
- closed loop S5 p100 i25: honest vehicles quarantined 6.5 %
- closed loop S5 p100 i50: honest vehicles quarantined 7.5 %
- closed loop S5 p100 i100: honest vehicles quarantined 7.0 %

## NEXUS
**1. Superior to baselines: NO (4)**
- n1 x=20 A3_M1: full 0.965 vs sfto 0.967
- n2 x=280 A3_M1: full 0.945 vs sfto 0.965
- n2 x=340 A3_M1: full 0.913 vs sfto 0.935
- n2 x=400 A3_M1: full 0.875 vs sfto 0.890
**2. No ablation inversion: NO (9)**
- N3 nolstm p20 A3_M1: ablated 0.9693 > full 0.9649
- N3 nolstm p40 A3_M1: ablated 0.9979 > full 0.9963
- N3 nolstm p60 A3_M1: ablated 0.9979 > full 0.9963
- N3 nolstm p80 A3_M1: ablated 0.9970 > full 0.9946
- N3 nozerotrust p20 A5_M1: ablated 0.6646 > full 0.6637
- N3 nozerotrust p20 A7_M1: ablated 0.6839 > full 0.6837
- N3 nozerotrust p20 A8_M1: ablated 0.7972 > full 0.7966
- N3 nozerotrust p40 A5_M1: ablated 0.8288 > full 0.8251
- N3 nozerotrust p60 A5_M1: ablated 0.7931 > full 0.7903
**3. No flat lines: NO (8)**
- n1: full A1_M1 flat over x (0.994-0.996, 4 points)
- n1: light macro_FPR flat over x (0.000-0.002, 4 points)
- n1: tap macro_FPR flat over x (0.002-0.003, 4 points)
- n1: efade macro_FPR flat over x (0.000-0.002, 4 points)
- n2: light macro_FPR flat over x (0.000-0.000, 6 points)
- n2: tap macro_FPR flat over x (0.002-0.004, 6 points)
- n2: efade macro_FPR flat over x (0.002-0.005, 6 points)
- M7 (crypto bytes per packet) is a per-packet constant by construction: 209,427 B (Full) and 204,864 B (No-Crypto) at every p and N; see the No-Crypto figure
**4. No odd results: NO (4)**
- n2: full A8_M1 dips at x=280 (0.429 between 0.618 and 0.494)
- n2: sfto A4_M1 dips at x=220 (0.578 between 0.652 and 0.632)
- closed loop n2 S5 x=100: honest vehicles quarantined 11.0 %
- closed loop n2 S6 x=100: honest vehicles quarantined 8.0 %

## Hydra
**1. Superior to baselines: N/A**
- n/a: Hydra has no baseline arm (the configurations are the comparison)
**2. No ablation inversion: N/A**
- n/a: no ablated arm
**3. No flat lines: YES**
**4. No odd results: NO (5)**
- p20: 'both' pooled macro 0.109 is below 'compromise only' 0.122
- p40: 'both' pooled macro 0.372 is below 'compromise only' 0.383
- p60: 'both' pooled macro 0.434 is below 'compromise only' 0.448
- p80: 'both' pooled macro 0.514 is below 'compromise only' 0.534
- p100: 'both' pooled macro 0.586 is below 'compromise only' 0.601


## Held items (run 2026-10-14, build 11504cf, local suspension off, detection only)
- AB6 against full, A7, detection only: seed 2 p20 AB6 0.413 vs full 0.575 (-0.163); seed 2 p40 0.459 vs 0.584 (-0.125); seed 3 p20 0.505 vs 0.641 (-0.135); seed 3 p40 0.550 vs 0.662 (-0.112). TP+FN identical in each pair (1686, 3393, 1576, 3093). No inversion.
- Benign N, average PDR on three flow draws (seeds 1, 2, 3): N = 280: 70.9 / 71.9 / 72.2; N = 340: 53.8 / 54.3 / 54.4; N = 400: 79.2 / 79.2 / 79.4. The N = 340 dip does not move with the flow draw (it stays at 54 on all three); benign false-alarm node cycles at N = 280 / 340 / 400 are 99-102 / 328-335 / 612-617 on every draw.
- HF detection-only rerun: 262 of 262 jobs rc 0, header local_susp=0. AB1 above full in 10 cells, unchanged by it (full values of AB1 cells at p20 identical to the suspension-on runs).
- Run headers: every run now carries `local_susp`; the 1,627 earlier event files carry a `# cfg_note local_susp=` line (1 for PHANTOM, NEXUS and all closed-loop runs, 0 for HF detection only).
