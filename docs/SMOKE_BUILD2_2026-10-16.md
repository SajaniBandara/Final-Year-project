## Build 2 smoke (seeds 2 and 3, 181 s)

### C1 S1 baseline (increasing with speed, NNLS) and AB13: adaptive against static at 10 / 60 / 140 km/h, p40
- static cutoff re-calibrated at 60 km/h under the new baseline: 7.53 ms
- S1 10 km/h seed 2: adaptive M1 0.896 DR 0.948 FPR 0.0060 | static M1 0.923 DR 0.950 FPR 0.0039 -> STATIC ABOVE
- S1 10 km/h seed 3: adaptive M1 0.916 DR 0.955 FPR 0.0046 | static M1 0.913 DR 0.965 FPR 0.0055 -> adaptive above
- S1 60 km/h seed 2: adaptive M1 0.949 DR 0.939 FPR 0.0013 | static M1 0.931 DR 0.950 FPR 0.0031 -> adaptive above
- S1 60 km/h seed 3: adaptive M1 0.932 DR 0.931 FPR 0.0023 | static M1 0.950 DR 0.948 FPR 0.0017 -> STATIC ABOVE
- S1 140 km/h seed 2: adaptive M1 0.963 DR 0.939 FPR 0.0004 | static M1 0.954 DR 0.950 FPR 0.0013 -> adaptive above
- S1 140 km/h seed 3: adaptive M1 0.969 DR 0.958 FPR 0.0006 | static M1 0.945 DR 0.944 FPR 0.0018 -> adaptive above
- S2 10 km/h seed 2: adaptive M1 0.945 DR 0.938 FPR 0.0056 | static M1 0.942 DR 0.929 FPR 0.0050 -> adaptive above
- S2 10 km/h seed 3: adaptive M1 0.952 DR 0.945 FPR 0.0049 | static M1 0.950 DR 0.940 FPR 0.0044 -> adaptive above
- S2 60 km/h seed 2: adaptive M1 0.942 DR 0.915 FPR 0.0020 | static M1 0.936 DR 0.904 FPR 0.0020 -> adaptive above
- S2 60 km/h seed 3: adaptive M1 0.960 DR 0.939 FPR 0.0012 | static M1 0.960 DR 0.946 FPR 0.0023 -> TIE
- S2 140 km/h seed 2: adaptive M1 0.952 DR 0.922 FPR 0.0007 | static M1 0.950 DR 0.921 FPR 0.0009 -> adaptive above
- S2 140 km/h seed 3: adaptive M1 0.956 DR 0.939 FPR 0.0022 | static M1 0.951 DR 0.928 FPR 0.0017 -> adaptive above

### C2 S4 relative rule: benign S4 false-alarm rate per node-cycle at every N (limit 1 %)
- N = 100: seed 2 0.00 %, seed 3 0.00 % -> PASS
- N = 160: seed 2 0.18 %, seed 3 0.20 % -> PASS
- N = 220: seed 2 0.95 %, seed 3 0.95 % -> PASS
- N = 280: seed 2 2.07 %, seed 3 2.08 % -> FAIL
- N = 340: seed 2 5.73 %, seed 3 5.76 % -> FAIL
- N = 400: seed 2 11.12 %, seed 3 11.16 % -> FAIL

### C3 A3 / A4 p40 against the attack rate: full against SFTO (M1, DR, FPR)
- S3 3.2 pkt/s seed 2: full M1 0.989 DR 1.000 FPR 0.0107 | SFTO M1 0.062 DR 0.033 FPR 0.0139 -> full above
- S3 3.2 pkt/s seed 3: full M1 0.984 DR 1.000 FPR 0.0160 | SFTO M1 0.048 DR 0.030 FPR 0.0155 -> full above
- S3 10 pkt/s seed 2: full M1 0.989 DR 1.000 FPR 0.0112 | SFTO M1 0.742 DR 0.740 FPR 0.0203 -> full above
- S3 10 pkt/s seed 3: full M1 0.984 DR 1.000 FPR 0.0160 | SFTO M1 0.741 DR 0.741 FPR 0.0224 -> full above
- S3 20 pkt/s seed 2: full M1 0.988 DR 1.000 FPR 0.0119 | SFTO M1 0.979 DR 1.000 FPR 0.0208 -> full above
- S3 20 pkt/s seed 3: full M1 0.984 DR 1.000 FPR 0.0164 | SFTO M1 0.978 DR 1.000 FPR 0.0221 -> full above
- S4 3.2 pkt/s seed 2: full M1 0.824 DR 0.834 FPR 0.0000 | SFTO M1 0.467 DR 0.411 FPR 0.0055 -> full above
- S4 3.2 pkt/s seed 3: full M1 0.862 DR 0.867 FPR 0.0000 | SFTO M1 0.496 DR 0.433 FPR 0.0047 -> full above
- S4 10 pkt/s seed 2: full M1 0.828 DR 0.839 FPR 0.0000 | SFTO M1 0.641 DR 0.635 FPR 0.0066 -> full above
- S4 10 pkt/s seed 3: full M1 0.861 DR 0.867 FPR 0.0000 | SFTO M1 0.650 DR 0.633 FPR 0.0055 -> full above
- S4 20 pkt/s seed 2: full M1 0.829 DR 0.841 FPR 0.0000 | SFTO M1 0.681 DR 0.684 FPR 0.0071 -> full above
- S4 20 pkt/s seed 3: full M1 0.874 DR 0.880 FPR 0.0000 | SFTO M1 0.712 DR 0.709 FPR 0.0062 -> full above

### C4 Hydra: breach rate, compromise only vs both, control plane variants p40
- A1 seed 2: compromise only 0.2038 (n=14259) | both 0.1144 (n=14772) -> FAIL
- A1 seed 3: compromise only 0.2085 (n=14309) | both 0.1276 (n=14671) -> FAIL
- A3 seed 2: compromise only 0.1427 (n=14020) | both 0.0740 (n=14292) -> FAIL
- A3 seed 3: compromise only 0.1465 (n=13901) | both 0.0757 (n=14642) -> FAIL
