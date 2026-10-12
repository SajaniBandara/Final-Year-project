# Gate 2026-10-12 (attribution rebuild)

104 runs. Commit d1f8acd. M1/DR/FPR event-scored (45 s warm-up).

## Detection only: M1, FP and S1 false alarms (full vs AB1 vs AB6 vs TAP)

| attack | p | seed | arm | M1 | DR | FPR | FP | S1 FP | S2 FP | LSTM FP | TP+FN |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A1 | p20 | s2 | ab1 | 0.916 | 0.842 | 0.000 | 0 | 0 | 0 | 0 | 203 |
| A1 | p20 | s2 | full | 0.988 | 0.986 | 0.000 | 2 | 2 | 0 | 0 | 214 |
| A1 | p20 | s2 | tap | 0.792 | 0.887 | 0.008 | 71 | 0 | 0 | 0 | 203 |
| A1 | p20 | s3 | ab1 | 0.941 | 0.889 | 0.000 | 0 | 0 | 0 | 0 | 261 |
| A1 | p20 | s3 | full | 0.990 | 0.980 | 0.000 | 0 | 0 | 0 | 0 | 253 |
| A1 | p20 | s3 | tap | 0.822 | 0.920 | 0.010 | 82 | 0 | 0 | 0 | 261 |
| A1 | p40 | s2 | ab1 | 0.932 | 0.874 | 0.000 | 0 | 0 | 0 | 0 | 412 |
| A1 | p40 | s2 | full | 0.993 | 0.987 | 0.000 | 0 | 0 | 0 | 0 | 397 |
| A1 | p40 | s2 | tap | 0.870 | 0.896 | 0.007 | 61 | 0 | 0 | 0 | 412 |
| A1 | p40 | s3 | ab1 | 0.946 | 0.899 | 0.000 | 0 | 0 | 0 | 0 | 467 |
| A1 | p40 | s3 | full | 0.982 | 0.971 | 0.000 | 2 | 2 | 0 | 0 | 451 |
| A1 | p40 | s3 | tap | 0.881 | 0.934 | 0.010 | 81 | 0 | 0 | 0 | 467 |
| A2 | p20 | s2 | ab1 | 0.508 | 0.279 | 0.000 | 0 | 0 | 0 | 0 | 854 |
| A2 | p20 | s2 | full | 0.942 | 0.900 | 0.000 | 2 | 1 | 1 | 1 | 847 |
| A2 | p20 | s2 | tap | 0.800 | 0.711 | 0.005 | 41 | 0 | 0 | 0 | 854 |
| A2 | p20 | s3 | ab1 | 0.435 | 0.208 | 0.000 | 0 | 0 | 0 | 0 | 948 |
| A2 | p20 | s3 | full | 0.920 | 0.861 | 0.000 | 0 | 0 | 0 | 0 | 961 |
| A2 | p20 | s3 | tap | 0.734 | 0.610 | 0.005 | 39 | 0 | 0 | 0 | 948 |
| A2 | p40 | s2 | ab1 | 0.494 | 0.281 | 0.000 | 2 | 0 | 2 | 0 | 1454 |
| A2 | p40 | s2 | full | 0.961 | 0.939 | 0.001 | 5 | 2 | 5 | 0 | 1448 |
| A2 | p40 | s2 | tap | 0.807 | 0.715 | 0.004 | 32 | 0 | 0 | 0 | 1454 |
| A2 | p40 | s3 | ab1 | 0.508 | 0.296 | 0.000 | 3 | 0 | 3 | 0 | 1409 |
| A2 | p40 | s3 | full | 0.938 | 0.903 | 0.001 | 9 | 3 | 9 | 0 | 1461 |
| A2 | p40 | s3 | tap | 0.776 | 0.671 | 0.005 | 36 | 0 | 0 | 0 | 1409 |
| A4 | p20 | s2 | ab1 | 0.861 | 0.856 | 0.001 | 5 | 0 | 0 | 5 | 4496 |
| A4 | p20 | s2 | full | 0.865 | 0.861 | 0.002 | 7 | 1 | 0 | 6 | 4496 |
| A4 | p20 | s3 | ab1 | 0.952 | 0.948 | 0.002 | 8 | 0 | 0 | 8 | 3902 |
| A4 | p20 | s3 | full | 0.953 | 0.954 | 0.005 | 25 | 0 | 0 | 25 | 3902 |
| A4 | p40 | s2 | ab1 | 0.824 | 0.834 | 0.001 | 2 | 0 | 0 | 2 | 5067 |
| A4 | p40 | s2 | full | 0.826 | 0.836 | 0.000 | 0 | 0 | 0 | 0 | 5067 |
| A4 | p40 | s3 | ab1 | 0.868 | 0.873 | 0.001 | 3 | 0 | 0 | 3 | 4865 |
| A4 | p40 | s3 | full | 0.870 | 0.875 | 0.001 | 4 | 0 | 0 | 4 | 4847 |
| A6 | p20 | s2 | ab1 | 0.480 | 0.398 | 0.006 | 25 | 0 | 0 | 5 | 4579 |
| A6 | p20 | s2 | ab6 | 0.465 | 0.389 | 0.004 | 14 | 0 | 0 | 3 | 4848 |
| A6 | p20 | s2 | full | 0.457 | 0.378 | 0.003 | 13 | 0 | 0 | 2 | 4848 |
| A6 | p20 | s3 | ab1 | 0.546 | 0.483 | 0.009 | 39 | 0 | 0 | 2 | 4477 |
| A6 | p20 | s3 | ab6 | 0.526 | 0.453 | 0.003 | 13 | 0 | 0 | 7 | 4619 |
| A6 | p20 | s3 | full | 0.526 | 0.451 | 0.001 | 6 | 0 | 0 | 0 | 4619 |
| A6 | p40 | s2 | ab1 | 0.539 | 0.518 | 0.000 | 0 | 0 | 0 | 0 | 5424 |
| A6 | p40 | s2 | ab6 | 0.543 | 0.534 | 0.000 | 0 | 0 | 0 | 0 | 5563 |
| A6 | p40 | s2 | full | 0.528 | 0.514 | 0.000 | 0 | 0 | 0 | 0 | 5563 |
| A6 | p40 | s3 | ab1 | 0.549 | 0.537 | 0.000 | 1 | 0 | 0 | 0 | 5494 |
| A6 | p40 | s3 | ab6 | 0.582 | 0.580 | 0.004 | 14 | 0 | 0 | 3 | 5430 |
| A6 | p40 | s3 | full | 0.569 | 0.562 | 0.003 | 11 | 0 | 0 | 0 | 5430 |
| A7 | p20 | s2 | ab1 | 0.537 | 0.558 | 0.061 | 437 | 0 | 0 | 17 | 1652 |
| A7 | p20 | s2 | ab6 | 0.404 | 0.219 | 0.005 | 32 | 0 | 0 | 9 | 1699 |
| A7 | p20 | s2 | full | 0.573 | 0.541 | 0.041 | 291 | 0 | 0 | 5 | 1699 |
| A7 | p20 | s3 | ab1 | 0.657 | 0.669 | 0.044 | 320 | 0 | 0 | 9 | 1497 |
| A7 | p20 | s3 | ab6 | 0.491 | 0.311 | 0.006 | 41 | 0 | 0 | 19 | 1588 |
| A7 | p20 | s3 | full | 0.638 | 0.624 | 0.040 | 286 | 0 | 0 | 10 | 1588 |
| A7 | p40 | s2 | ab1 | 0.580 | 0.464 | 0.007 | 40 | 0 | 0 | 8 | 3206 |
| A7 | p40 | s2 | ab6 | 0.443 | 0.308 | 0.008 | 41 | 0 | 0 | 35 | 3418 |
| A7 | p40 | s2 | full | 0.581 | 0.458 | 0.001 | 6 | 0 | 0 | 0 | 3418 |
| A7 | p40 | s3 | ab1 | 0.640 | 0.530 | 0.001 | 3 | 0 | 0 | 0 | 3356 |
| A7 | p40 | s3 | ab6 | 0.546 | 0.415 | 0.006 | 34 | 0 | 0 | 16 | 3116 |
| A7 | p40 | s3 | full | 0.659 | 0.552 | 0.003 | 18 | 0 | 0 | 0 | 3116 |

## Closed loop: honest quarantined and containment

| attack | p | seed | arm | honest vehicles quarantined | % of 200 | honest RSUs | attackers | contained | contained % | M1 (CL) |
|---|---|---|---|---|---|---|---|---|---|---|
| A1 | p20 | s2 | ab1 | 0 | 0.0 | 0 | 16 | 0 | 0 | 0.920 |
| A1 | p20 | s2 | full | 0 | 0.0 | 0 | 16 | 7 | 44 | 1.000 |
| A1 | p20 | s3 | ab1 | 0 | 0.0 | 0 | 16 | 0 | 0 | 0.912 |
| A1 | p20 | s3 | full | 0 | 0.0 | 0 | 16 | 7 | 44 | 0.972 |
| A1 | p40 | s2 | ab1 | 0 | 0.0 | 0 | 32 | 0 | 0 | 0.954 |
| A1 | p40 | s2 | full | 0 | 0.0 | 0 | 32 | 17 | 53 | 1.000 |
| A1 | p40 | s3 | ab1 | 0 | 0.0 | 0 | 32 | 0 | 0 | 0.933 |
| A1 | p40 | s3 | full | 0 | 0.0 | 0 | 32 | 14 | 44 | 0.976 |
| A2 | p20 | s2 | ab1 | 0 | 0.0 | 0 | 73 | 37 | 51 | 0.699 |
| A2 | p20 | s2 | full | 0 | 0.0 | 0 | 68 | 42 | 62 | 0.802 |
| A2 | p20 | s3 | ab1 | 0 | 0.0 | 0 | 80 | 43 | 54 | 0.500 |
| A2 | p20 | s3 | full | 0 | 0.0 | 0 | 78 | 46 | 59 | 0.707 |
| A2 | p40 | s2 | ab1 | 0 | 0.0 | 0 | 126 | 77 | 61 | 0.704 |
| A2 | p40 | s2 | full | 0 | 0.0 | 0 | 128 | 87 | 68 | 0.763 |
| A2 | p40 | s3 | ab1 | 0 | 0.0 | 0 | 130 | 81 | 62 | 0.470 |
| A2 | p40 | s3 | full | 0 | 0.0 | 0 | 129 | 91 | 71 | 0.785 |
| A4 | p20 | s2 | ab1 | 0 | 0.0 | 0 | 40 | 0 | 0 | 0.861 |
| A4 | p20 | s2 | full | 0 | 0.0 | 0 | 40 | 18 | 45 | 0.520 |
| A4 | p20 | s3 | ab1 | 0 | 0.0 | 0 | 37 | 0 | 0 | 0.952 |
| A4 | p20 | s3 | full | 0 | 0.0 | 0 | 37 | 19 | 51 | 0.512 |
| A4 | p40 | s2 | ab1 | 0 | 0.0 | 0 | 44 | 0 | 0 | 0.824 |
| A4 | p40 | s2 | full | 2 | 1.0 | 0 | 44 | 25 | 57 | 0.332 |
| A4 | p40 | s3 | ab1 | 0 | 0.0 | 0 | 45 | 0 | 0 | 0.868 |
| A4 | p40 | s3 | full | 0 | 0.0 | 0 | 45 | 23 | 51 | 0.414 |
| A6 | p20 | s2 | ab1 | 6 | 3.0 | 44 | 54 | 34 | 63 | 0.000 |
| A6 | p20 | s2 | ab6 | 0 | 0.0 | 0 | 60 | 0 | 0 | 0.465 |
| A6 | p20 | s2 | full | 13 | 6.5 | 30 | 54 | 35 | 65 | nan |
| A6 | p20 | s3 | ab1 | 5 | 2.5 | 30 | 55 | 35 | 64 | -0.000 |
| A6 | p20 | s3 | ab6 | 0 | 0.0 | 0 | 58 | 0 | 0 | 0.526 |
| A6 | p20 | s3 | full | 9 | 4.5 | 32 | 55 | 38 | 69 | nan |
| A6 | p40 | s2 | ab1 | 5 | 2.5 | 15 | 106 | 44 | 42 | 0.000 |
| A6 | p40 | s2 | ab6 | 0 | 0.0 | 0 | 108 | 0 | 0 | 0.543 |
| A6 | p40 | s2 | full | 11 | 5.5 | 12 | 106 | 43 | 41 | 0.000 |
| A6 | p40 | s3 | ab1 | 1 | 0.5 | 11 | 107 | 47 | 44 | 0.141 |
| A6 | p40 | s3 | ab6 | 0 | 0.0 | 0 | 108 | 0 | 0 | 0.582 |
| A6 | p40 | s3 | full | 3 | 1.5 | 13 | 107 | 42 | 39 | nan |
| A7 | p20 | s2 | ab1 | 7 | 3.5 | 41 | 13 | 13 | 100 | nan |
| A7 | p20 | s2 | ab6 | 0 | 0.0 | 0 | 13 | 0 | 0 | 0.404 |
| A7 | p20 | s2 | full | 6 | 3.0 | 40 | 13 | 13 | 100 | nan |
| A7 | p20 | s3 | ab1 | 4 | 2.0 | 40 | 13 | 13 | 100 | nan |
| A7 | p20 | s3 | ab6 | 0 | 0.0 | 0 | 13 | 0 | 0 | 0.491 |
| A7 | p20 | s3 | full | 2 | 1.0 | 41 | 13 | 13 | 100 | nan |
| A7 | p40 | s2 | ab1 | 10 | 5.0 | 39 | 26 | 26 | 100 | nan |
| A7 | p40 | s2 | ab6 | 0 | 0.0 | 0 | 26 | 0 | 0 | 0.443 |
| A7 | p40 | s2 | full | 9 | 4.5 | 38 | 26 | 26 | 100 | nan |
| A7 | p40 | s3 | ab1 | 4 | 2.0 | 39 | 26 | 25 | 96 | nan |
| A7 | p40 | s3 | ab6 | 0 | 0.0 | 0 | 26 | 0 | 0 | 0.546 |
| A7 | p40 | s3 | full | 8 | 4.0 | 38 | 26 | 25 | 96 | nan |

## Pass checks

- A1 p20 seed 2: AB1 M1 0.916 vs full 0.988 -> PASS
- A1 p20 seed 3: AB1 M1 0.941 vs full 0.990 -> PASS
- A1 p40 seed 2: AB1 M1 0.932 vs full 0.993 -> PASS
- A1 p40 seed 3: AB1 M1 0.946 vs full 0.982 -> PASS
- A2 p20 seed 2: AB1 M1 0.508 vs full 0.942 -> PASS
- A2 p20 seed 3: AB1 M1 0.435 vs full 0.920 -> PASS
- A2 p40 seed 2: AB1 M1 0.494 vs full 0.961 -> PASS
- A2 p40 seed 3: AB1 M1 0.508 vs full 0.938 -> PASS
- A4 p20 seed 2: AB1 M1 0.861 vs full 0.865 -> PASS
- A4 p20 seed 3: AB1 M1 0.952 vs full 0.953 -> PASS
- A4 p40 seed 2: AB1 M1 0.824 vs full 0.826 -> PASS
- A4 p40 seed 3: AB1 M1 0.868 vs full 0.870 -> PASS
- A6 p20 seed 2: AB1 M1 0.480 vs full 0.457 -> FAIL (ablated arm above full by > 0.01)
- A6 p20 seed 2: AB6 M1 0.465 vs full 0.457 -> PASS
- A6 p20 seed 3: AB1 M1 0.546 vs full 0.526 -> FAIL (ablated arm above full by > 0.01)
- A6 p20 seed 3: AB6 M1 0.526 vs full 0.526 -> PASS
- A6 p40 seed 2: AB1 M1 0.539 vs full 0.528 -> FAIL (ablated arm above full by > 0.01)
- A6 p40 seed 2: AB6 M1 0.543 vs full 0.528 -> FAIL (ablated arm above full by > 0.01)
- A6 p40 seed 3: AB1 M1 0.549 vs full 0.569 -> PASS
- A6 p40 seed 3: AB6 M1 0.582 vs full 0.569 -> FAIL (ablated arm above full by > 0.01)
- A7 p20 seed 2: AB1 M1 0.537 vs full 0.573 -> PASS
- A7 p20 seed 2: AB6 M1 0.404 vs full 0.573 -> PASS
- A7 p20 seed 3: AB1 M1 0.657 vs full 0.638 -> FAIL (ablated arm above full by > 0.01)
- A7 p20 seed 3: AB6 M1 0.491 vs full 0.638 -> PASS
- A7 p40 seed 2: AB1 M1 0.580 vs full 0.581 -> PASS
- A7 p40 seed 2: AB6 M1 0.443 vs full 0.581 -> PASS
- A7 p40 seed 3: AB1 M1 0.640 vs full 0.659 -> PASS
- A7 p40 seed 3: AB6 M1 0.546 vs full 0.659 -> PASS
- A1 p20 seed 2 CL: honest vehicles quarantined 0.0 % -> PASS
- A1 p20 seed 3 CL: honest vehicles quarantined 0.0 % -> PASS
- A1 p40 seed 2 CL: honest vehicles quarantined 0.0 % -> PASS
- A1 p40 seed 3 CL: honest vehicles quarantined 0.0 % -> PASS
- A2 p20 seed 2 CL: honest vehicles quarantined 0.0 % -> PASS
- A2 p20 seed 3 CL: honest vehicles quarantined 0.0 % -> PASS
- A2 p40 seed 2 CL: honest vehicles quarantined 0.0 % -> PASS
- A2 p40 seed 3 CL: honest vehicles quarantined 0.0 % -> PASS
- A4 p20 seed 2 CL: honest vehicles quarantined 0.0 % -> PASS
- A4 p20 seed 3 CL: honest vehicles quarantined 0.0 % -> PASS
- A4 p40 seed 2 CL: honest vehicles quarantined 1.0 % -> PASS
- A4 p40 seed 3 CL: honest vehicles quarantined 0.0 % -> PASS
- A6 p20 seed 2 CL: honest vehicles quarantined 6.5 % -> FAIL (> 5 %)
- A6 p20 seed 3 CL: honest vehicles quarantined 4.5 % -> PASS
- A6 p40 seed 2 CL: honest vehicles quarantined 5.5 % -> FAIL (> 5 %)
- A6 p40 seed 3 CL: honest vehicles quarantined 1.5 % -> PASS
- A7 p20 seed 2 CL: honest vehicles quarantined 3.0 % -> PASS
- A7 p20 seed 3 CL: honest vehicles quarantined 1.0 % -> PASS
- A7 p40 seed 2 CL: honest vehicles quarantined 4.5 % -> PASS
- A7 p40 seed 3 CL: honest vehicles quarantined 4.0 % -> PASS
