# Smoke on the audit branch (build 27e7a29), seeds 2 and 3, 181 s, nothing on seed 1

300 of 300 runs finished clean, 0 with a non-zero exit. Generated 2026-10-21 09:06.

Scoring: each paper's own detector family (event_scorer default); baselines ride in the full run. p = 100 shows DR only. A smoke checks direction, not final magnitudes.

## Delay family (A1, A2): full (own family) against TAP, detection only, SOTA cells (Exp 1 / N1 / Exp 5 / Exp 2-4 end points)
| tag | seed | M1 full | DR | FPR | M1 TAP | TTD full (ms) | TTD TAP (ms) | full above baseline | system FPR |
|---|---|---|---|---|---|---|---|---|---|
| nx_n1_A1_p40_full_do_s2 | 2 | 0.990 | 0.989 | 0.0008 | 0.862 | 103 | 103 | PASS | 0.0165 |
| nx_n1_A1_p40_full_do_s3 | 3 | 0.990 | 0.981 | 0.0000 | 0.863 | 105 | 105 | PASS | 0.0114 |
| nx_n1_A2_p40_full_do_s2 | 2 | 0.968 | 0.966 | 0.0043 | 0.784 | 224 | 140 | PASS | 0.0100 |
| nx_n1_A2_p40_full_do_s3 | 3 | 0.957 | 0.937 | 0.0013 | 0.753 | 124 | 110 | PASS | 0.0085 |
| nx_n2_N100_A1_full_do_s2 | 2 | 0.969 | 0.965 | 0.0012 | 0.863 | 99 | 99 | PASS | 0.0111 |
| nx_n2_N100_A1_full_do_s3 | 3 | 0.985 | 0.990 | 0.0010 | 0.888 | 103 | 103 | PASS | 0.0135 |
| nx_n2_N340_A1_full_do_s2 | 2 | 0.984 | 0.972 | 0.0001 | 0.811 | 105 | 104 | PASS | 0.0267 |
| nx_n2_N340_A1_full_do_s3 | 3 | 0.972 | 0.953 | 0.0004 | 0.819 | 105 | 104 | PASS | 0.0242 |
| ph_e1_A1_K1_d100_full_do_s2 | 2 | 0.980 | 0.962 | 0.0000 | 0.886 | 103 | 103 | PASS | 0.0174 |
| ph_e1_A1_K1_d100_full_do_s3 | 3 | 0.998 | 0.996 | 0.0000 | 0.911 | 106 | 106 | PASS | 0.0182 |
| ph_e1_A1_K4_d100_full_do_s2 | 2 | 0.989 | 0.984 | 0.0005 | 0.904 | 104 | 104 | PASS | 0.0113 |
| ph_e1_A1_K4_d100_full_do_s3 | 3 | 0.990 | 0.989 | 0.0009 | 0.898 | 106 | 105 | PASS | 0.0118 |
| ph_e1_A1_p40_d100_full_do_s2 | 2 | 0.990 | 0.986 | 0.0002 | 0.905 | 104 | 104 | PASS | 0.0145 |
| ph_e1_A1_p40_d100_full_do_s3 | 3 | 0.982 | 0.972 | 0.0004 | 0.910 | 105 | 105 | PASS | 0.0202 |
| ph_e1_A2_p40_d100_full_do_s2 | 2 | 0.958 | 0.935 | 0.0007 | 0.815 | 152 | 110 | PASS | 0.0051 |
| ph_e1_A2_p40_d100_full_do_s3 | 3 | 0.955 | 0.932 | 0.0014 | 0.762 | 201 | 105 | PASS | 0.0096 |
| ph_e2_v10_A1_full_do_s2 | 2 | 0.968 | 0.942 | 0.0001 | 0.891 | 103 | 103 | PASS | 0.0187 |
| ph_e2_v10_A1_full_do_s3 | 3 | 0.959 | 0.931 | 0.0004 | 0.894 | 109 | 109 | PASS | 0.0157 |
| ph_e2_v10_A2_full_do_s2 | 2 | 0.954 | 0.953 | 0.0068 | 0.781 | 197 | 109 | PASS | 0.0105 |
| ph_e2_v10_A2_full_do_s3 | 3 | 0.944 | 0.939 | 0.0074 | 0.771 | 131 | 110 | PASS | 0.0120 |
| ph_e2_v150_A1_full_do_s2 | 2 | 0.973 | 0.952 | 0.0001 | 0.909 | 102 | 102 | PASS | 0.0232 |
| ph_e2_v150_A1_full_do_s3 | 3 | 0.968 | 0.953 | 0.0005 | 0.910 | 108 | 108 | PASS | 0.0259 |
| ph_e3_N100_A1_full_do_s2 | 2 | 0.976 | 0.953 | 0.0000 | 0.930 | 99 | 99 | PASS | 0.0080 |
| ph_e3_N100_A1_full_do_s3 | 3 | 0.979 | 0.960 | 0.0000 | 0.940 | 103 | 103 | PASS | 0.0092 |
| ph_e3_N340_A1_full_do_s2 | 2 | 0.968 | 0.943 | 0.0001 | 0.902 | 104 | 104 | PASS | 0.0464 |
| ph_e3_N340_A1_full_do_s3 | 3 | 0.966 | 0.935 | 0.0000 | 0.876 | 102 | 102 | PASS | 0.0483 |
| ph_e4_r0p1_A1_full_do_s2 | 2 | 0.982 | 0.965 | 0.0000 | 0.872 | 105 | 103 | PASS | 0.0162 |
| ph_e4_r0p1_A1_full_do_s3 | 3 | 0.962 | 0.926 | 0.0000 | 0.872 | 105 | 100 | PASS | 0.0202 |
| ph_e4_r1p0_A1_full_do_s2 | 2 | 0.990 | 0.986 | 0.0002 | 0.905 | 104 | 104 | PASS | 0.0145 |
| ph_e4_r1p0_A1_full_do_s3 | 3 | 0.982 | 0.972 | 0.0004 | 0.910 | 105 | 105 | PASS | 0.0202 |
| ph_e5_A1_full_do_s2 | 2 | 0.990 | 0.986 | 0.0002 | 0.905 | 104 | 104 | PASS | 0.0145 |
| ph_e5_A1_full_do_s3 | 3 | 0.982 | 0.972 | 0.0004 | 0.910 | 105 | 105 | PASS | 0.0202 |

**Requirement 1 (full above TAP), smoke:** 32 of 32 cells.

## Flow-table family (A3, A4): full (own family) against SFTO-Guard, detection only, SOTA cells (Exp 1 / N1 / Exp 5 / Exp 2-4 end points)
| tag | seed | M1 full | DR | FPR | M1 SFTO-Guard | TTD full (ms) | TTD SFTO-Guard (ms) | full above baseline | system FPR |
|---|---|---|---|---|---|---|---|---|---|
| nx_n1_A3_p40_full_do_s2 | 2 | 1.000 | 1.000 | 0.0000 | 0.987 | 998 | 6000 | PASS | 0.0123 |
| nx_n1_A3_p40_full_do_s3 | 3 | 1.000 | 1.000 | 0.0000 | 0.987 | 998 | 6000 | PASS | 0.0144 |
| nx_n1_A4_p40_full_do_s2 | 2 | 0.533 | 0.790 | 0.0000 | 0.608 | 35998 | 5950 | FAIL | 0.0011 |
| nx_n1_A4_p40_full_do_s3 | 3 | 0.535 | 0.791 | 0.0000 | 0.606 | 35998 | 5950 | FAIL | 0.0011 |
| ph_e1_A3_K1_full_do_s2 | 2 | 0.986 | 1.000 | 0.0069 | 0.975 | 998 | 30500 | PASS | 0.0147 |
| ph_e1_A3_K1_full_do_s3 | 3 | 0.979 | 1.000 | 0.0104 | 0.974 | 998 | 30500 | PASS | 0.0179 |
| ph_e1_A3_K4_full_do_s2 | 2 | 1.000 | 1.000 | 0.0000 | 0.000 | 998 | 30000 | PASS | 0.0000 |
| ph_e1_A3_K4_full_do_s3 | 3 | 1.000 | 1.000 | 0.0000 | 0.000 | 998 | 30000 | PASS | 0.0000 |
| ph_e1_A3_p40_full_do_s2 | 2 | 0.990 | 1.000 | 0.0100 | 0.978 | 998 | 30500 | PASS | 0.0205 |
| ph_e1_A3_p40_full_do_s3 | 3 | 0.985 | 1.000 | 0.0151 | 0.977 | 998 | 30500 | PASS | 0.0233 |
| ph_e1_A4_p40_full_do_s2 | 2 | 0.690 | 0.685 | 0.0000 | 0.683 | 35998 | 9000 | PASS | 0.0000 |
| ph_e1_A4_p40_full_do_s3 | 3 | 0.733 | 0.724 | 0.0000 | 0.714 | 35998 | 12475 | PASS | 0.0000 |
| ph_e2_v10_A3_full_do_s2 | 2 | 1.000 | 1.000 | 0.0000 | 0.993 | 998 | 29500 | PASS | 0.0333 |
| ph_e2_v10_A3_full_do_s3 | 3 | 1.000 | 1.000 | 0.0000 | 0.993 | 998 | 29000 | PASS | 0.0310 |
| ph_e2_v150_A3_full_do_s2 | 2 | 0.972 | 1.000 | 0.0281 | 0.965 | 998 | 29500 | PASS | 0.0395 |
| ph_e2_v150_A3_full_do_s3 | 3 | 0.973 | 1.000 | 0.0271 | 0.965 | 998 | 29500 | PASS | 0.0356 |
| ph_e3_N100_A3_full_do_s2 | 2 | 1.000 | 1.000 | 0.0000 | 0.993 | 998 | 31000 | PASS | 0.0121 |
| ph_e3_N100_A3_full_do_s3 | 3 | 1.000 | 1.000 | 0.0000 | 0.993 | 998 | 31000 | PASS | 0.0107 |
| ph_e3_N340_A3_full_do_s2 | 2 | 0.945 | 1.000 | 0.0559 | 0.941 | 998 | 21000 | PASS | 0.0611 |
| ph_e3_N340_A3_full_do_s3 | 3 | 0.945 | 1.000 | 0.0559 | 0.940 | 998 | 21000 | PASS | 0.0646 |
| ph_e3_N340_A4_full_do_s2 | 2 | 0.859 | 0.878 | 0.0000 | 0.837 | 35998 | 4000 | PASS | 0.0000 |
| ph_e3_N340_A4_full_do_s3 | 3 | 0.859 | 0.878 | 0.0000 | 0.838 | 35998 | 4000 | PASS | 0.0000 |
| ph_e4_A3_full_do_s2 | 2 | 0.990 | 1.000 | 0.0100 | 0.978 | 998 | 30500 | PASS | 0.0205 |
| ph_e4_A3_full_do_s3 | 3 | 0.985 | 1.000 | 0.0151 | 0.977 | 998 | 30500 | PASS | 0.0233 |
| ph_e4_A4_full_do_s2 | 2 | 0.690 | 0.685 | 0.0000 | 0.683 | 35998 | 9000 | PASS | 0.0000 |
| ph_e4_A4_full_do_s3 | 3 | 0.733 | 0.724 | 0.0000 | 0.714 | 35998 | 12475 | PASS | 0.0000 |
| ph_e5_A3_full_do_s2 | 2 | 0.990 | 1.000 | 0.0100 | 0.978 | 998 | 30500 | PASS | 0.0205 |
| ph_e5_A3_full_do_s3 | 3 | 0.985 | 1.000 | 0.0151 | 0.977 | 998 | 30500 | PASS | 0.0233 |

**Requirement 1 (full above SFTO-Guard), smoke:** 26 of 28 cells.

## Hidden-forwarding family (A5-A8): full (own family) against eFADE, detection only, SOTA cells (Exp 1 / N1 / Exp 5 / Exp 2-4 end points)
| tag | seed | M1 full | DR | FPR | M1 eFADE | TTD full (ms) | TTD eFADE (ms) | full above baseline | system FPR |
|---|---|---|---|---|---|---|---|---|---|
| nx_n1_A5_p40_full_do_s2 | 2 | 0.610 | 0.765 | 0.0216 | 0.078 | 209 | 32574 | PASS | 0.0216 |
| nx_n1_A5_p40_full_do_s3 | 3 | 0.616 | 0.706 | 0.0162 | 0.048 | 24 | 22435 | PASS | 0.0162 |
| nx_n1_A6_p40_full_do_s2 | 2 | 0.905 | 0.888 | 0.0089 | 0.245 | 5 | 18489 | PASS | 0.0089 |
| nx_n1_A6_p40_full_do_s3 | 3 | 0.911 | 0.883 | 0.0058 | 0.246 | 5 | 10089 | PASS | 0.0058 |
| nx_n1_A7_p40_full_do_s2 | 2 | 0.767 | 0.939 | 0.0154 | 0.038 | 3 | 26994 | PASS | 0.0154 |
| nx_n1_A7_p40_full_do_s3 | 3 | 0.799 | 0.943 | 0.0131 | 0.058 | 4 | 28168 | PASS | 0.0131 |
| nx_n1_A8_p40_full_do_s2 | 2 | 0.978 | 0.987 | 0.0043 | 0.207 | 3 | 14735 | PASS | 0.0043 |
| nx_n1_A8_p40_full_do_s3 | 3 | 0.971 | 0.986 | 0.0062 | 0.238 | 3 | 13809 | PASS | 0.0062 |
| nx_n2_N100_A5_full_do_s2 | 2 | 0.664 | 0.720 | 0.0143 | 0.178 | 6 | 21561 | PASS | 0.0143 |
| nx_n2_N100_A5_full_do_s3 | 3 | 0.622 | 0.647 | 0.0140 | 0.120 | 4 | 10106 | PASS | 0.0140 |
| nx_n2_N340_A5_full_do_s2 | 2 | 0.516 | 0.670 | 0.0210 | 0.033 | 5 | 10033 | PASS | 0.0269 |
| nx_n2_N340_A5_full_do_s3 | 3 | 0.523 | 0.638 | 0.0170 | 0.021 | 4 | 10842 | PASS | 0.0238 |
| vg_e1_A5_p40_i100_full_do_s2 | 2 | 0.519 | 0.472 | 0.0076 | 0.052 | 4 | 20294 | PASS | 0.0161 |
| vg_e1_A5_p40_i100_full_do_s3 | 3 | 0.646 | 0.588 | 0.0070 | 0.056 | 4 | 34531 | PASS | 0.0181 |
| vg_e1_A6_p40_i100_full_do_s2 | 2 | 0.927 | 0.892 | 0.0026 | 0.340 | 42 | 1795 | PASS | 0.0048 |
| vg_e1_A6_p40_i100_full_do_s3 | 3 | 0.920 | 0.885 | 0.0034 | 0.259 | 13 | 13457 | PASS | 0.0078 |
| vg_e1_A7_p40_i100_full_do_s2 | 2 | 0.815 | 0.933 | 0.0076 | 0.077 | 3 | 23829 | PASS | 0.0156 |
| vg_e1_A7_p40_i100_full_do_s3 | 3 | 0.874 | 0.951 | 0.0075 | 0.077 | 4 | 29606 | PASS | 0.0178 |
| vg_e1_A8_p40_i100_full_do_s2 | 2 | 0.981 | 0.990 | 0.0030 | 0.254 | 2 | 5503 | PASS | 0.0067 |
| vg_e1_A8_p40_i100_full_do_s3 | 3 | 0.979 | 0.984 | 0.0029 | 0.236 | 3 | 13372 | PASS | 0.0074 |
| vg_e2_v10_A5_full_do_s2 | 2 | 0.852 | 0.941 | 0.0157 | 0.150 | 5 | 36474 | PASS | 0.0157 |
| vg_e2_v10_A5_full_do_s3 | 3 | 0.861 | 0.914 | 0.0122 | 0.163 | 5 | 34531 | PASS | 0.0122 |
| vg_e2_v10_A6_full_do_s2 | 2 | 0.980 | 0.983 | 0.0044 | 0.254 | 4 | 11763 | PASS | 0.0044 |
| vg_e2_v10_A6_full_do_s3 | 3 | 0.982 | 0.983 | 0.0036 | 0.247 | 5 | 11383 | PASS | 0.0036 |
| vg_e2_v150_A5_full_do_s2 | 2 | 0.518 | 0.390 | 0.0056 | 0.091 | 5 | 29068 | PASS | 0.0213 |
| vg_e2_v150_A5_full_do_s3 | 3 | 0.550 | 0.433 | 0.0067 | 0.096 | 5 | 28602 | PASS | 0.0220 |
| vg_e2_v150_A6_full_do_s2 | 2 | 0.897 | 0.850 | 0.0025 | 0.357 | 13 | 8796 | PASS | 0.0050 |
| vg_e2_v150_A6_full_do_s3 | 3 | 0.904 | 0.861 | 0.0028 | 0.337 | 7 | 5064 | PASS | 0.0053 |
| vg_e3_N100_A5_full_do_s2 | 2 | 0.730 | 0.741 | 0.0100 | 0.095 | 4 | 11318 | PASS | 0.0101 |
| vg_e3_N100_A5_full_do_s3 | 3 | 0.671 | 0.671 | 0.0110 | 0.084 | 5 | 13791 | PASS | 0.0110 |
| vg_e3_N100_A6_full_do_s2 | 2 | 0.903 | 0.875 | 0.0056 | 0.301 | 7 | 3881 | PASS | 0.0056 |
| vg_e3_N100_A6_full_do_s3 | 3 | 0.902 | 0.865 | 0.0046 | 0.304 | 7 | 2786 | PASS | 0.0046 |
| vg_e3_N340_A5_full_do_s2 | 2 | 0.497 | 0.481 | 0.0077 | 0.041 | 6 | 9524 | PASS | 0.0429 |
| vg_e3_N340_A5_full_do_s3 | 3 | 0.550 | 0.511 | 0.0068 | 0.064 | 4 | 8898 | PASS | 0.0419 |
| vg_e3_N340_A6_full_do_s2 | 2 | 0.932 | 0.905 | 0.0034 | 0.259 | 5 | 4576 | PASS | 0.0220 |
| vg_e3_N340_A6_full_do_s3 | 3 | 0.904 | 0.859 | 0.0032 | 0.261 | 7 | 4628 | PASS | 0.0188 |
| vg_e4_aoei100_A5_full_do_s2 | 2 | 0.463 | 0.411 | 0.0072 | 0.036 | 3 | 29035 | PASS | 0.0159 |
| vg_e4_aoei100_A5_full_do_s3 | 3 | 0.548 | 0.450 | 0.0064 | 0.084 | 3 | 23652 | PASS | 0.0170 |
| vg_e4_aoei100_A6_full_do_s2 | 2 | 0.945 | 0.927 | 0.0033 | 0.326 | 3 | 4843 | PASS | 0.0064 |
| vg_e4_aoei100_A6_full_do_s3 | 3 | 0.878 | 0.815 | 0.0028 | 0.262 | 4 | 11131 | PASS | 0.0066 |
| vg_e4_aoei10_A5_full_do_s2 | 2 | 0.331 | 0.625 | 0.0105 | -0.005 | 5 | 58047 | PASS | 0.0190 |
| vg_e4_aoei10_A5_full_do_s3 | 3 | 0.311 | 0.553 | 0.0110 | 0.016 | 1238 | 45656 | PASS | 0.0222 |
| vg_e4_aoei10_A6_full_do_s2 | 2 | 0.732 | 0.723 | 0.0069 | 0.038 | 7 | 47481 | PASS | 0.0147 |
| vg_e4_aoei10_A6_full_do_s3 | 3 | 0.679 | 0.627 | 0.0074 | 0.048 | 6 | 58631 | PASS | 0.0164 |
| vg_e5_A5_full_do_s2 | 2 | 0.519 | 0.472 | 0.0076 | 0.052 | 4 | 20294 | PASS | 0.0161 |
| vg_e5_A5_full_do_s3 | 3 | 0.646 | 0.588 | 0.0070 | 0.056 | 4 | 34531 | PASS | 0.0181 |
| vg_e5_A7_full_do_s2 | 2 | 0.815 | 0.933 | 0.0076 | 0.077 | 3 | 23829 | PASS | 0.0156 |
| vg_e5_A7_full_do_s3 | 3 | 0.874 | 0.951 | 0.0075 | 0.077 | 4 | 29606 | PASS | 0.0178 |

**Requirement 1 (full above eFADE), smoke:** 48 of 48 cells.

## Detection FPR of MOBIGUARD's own family per variant (limit 5 %) and benign system FPR
- cells with FPR above 5 %: 2 of 112  ph_e3_N340_A3_full_do_s2 0.056, ph_e3_N340_A3_full_do_s3 0.056

## Closed loop: honest vehicles quarantined (limit 5 %), containment, M4, M6
| tag | seed | honest % | attackers | contained % | M4 (ms) | M6 (ms) | honest <= 5 % |
|---|---|---|---|---|---|---|---|
| nx_n1_A1_p40_full_cl_s2 | 2 | 0.0 | 32 | 66 | 391 | 14.8 | PASS |
| nx_n1_A1_p40_full_cl_s3 | 3 | 0.0 | 32 | 59 | 127 | 13.0 | PASS |
| nx_n1_A3_p40_full_cl_s2 | 2 | 0.0 | 31 | 45 | n/a | 14.2 | PASS |
| nx_n1_A3_p40_full_cl_s3 | 3 | 0.0 | 31 | 39 | n/a | 9.6 | PASS |
| nx_n1_A5_p40_full_cl_s2 | 2 | 0.0 | 27 | 96 | 3181 | 11.4 | PASS |
| nx_n1_A5_p40_full_cl_s3 | 3 | 0.0 | 27 | 96 | 2146 | 13.6 | PASS |
| nx_n1_A7_p40_full_cl_s2 | 2 | 0.0 | 26 | 100 | 3097 | 9.7 | PASS |
| nx_n1_A7_p40_full_cl_s3 | 3 | 0.0 | 26 | 100 | 4891 | 10.6 | PASS |
| nx_n3_nocrypto_A1_p40_nocrypto_cl_s2 | 2 | 0.0 | 32 | 66 | 391 | 14.8 | PASS |
| nx_n3_nocrypto_A1_p40_nocrypto_cl_s3 | 3 | 0.0 | 32 | 59 | 127 | 13.0 | PASS |
| nx_n3_nolstm_A5_p40_nolstm_cl_s2 | 2 | 0.0 | 27 | 96 | 3181 | 11.4 | PASS |
| nx_n3_nolstm_A5_p40_nolstm_cl_s3 | 3 | 0.0 | 27 | 96 | 2146 | 13.6 | PASS |
| nx_n3_nozerotrust_A1_p40_nozerotrust_cl_s2 | 2 | 0.0 | 32 | 56 | 44728 | 14.2 | PASS |
| nx_n3_nozerotrust_A1_p40_nozerotrust_cl_s3 | 3 | 0.0 | 32 | 56 | 60104 | 14.0 | PASS |
| ph_ab10_A1_p40_cl_s2 | 2 | 0.0 | 32 | 34 | 989 | 22.8 | PASS |
| ph_ab10_A1_p40_cl_s3 | 3 | 0.0 | 32 | 34 | 201 | 30.8 | PASS |
| ph_ab10_A2_p40_cl_s2 | 2 | 0.0 | 128 | 77 | 45881 | 15.2 | PASS |
| ph_ab10_A2_p40_cl_s3 | 3 | 0.0 | 129 | 70 | 56654 | 25.2 | PASS |
| ph_ab11rot0_A1_p40_cl_s2 | 2 | 0.0 | 32 | 31 | 434 | 14.9 | PASS |
| ph_ab11rot0_A1_p40_cl_s3 | 3 | 0.0 | 32 | 34 | 121 | 30.4 | PASS |
| ph_ab11rot1_A1_p40_cl_s2 | 2 | 0.0 | 32 | 31 | 434 | 14.9 | PASS |
| ph_ab11rot1_A1_p40_cl_s3 | 3 | 0.0 | 32 | 34 | 121 | 30.4 | PASS |
| ph_ab12_A1_p40_cl_s2 | 2 | 0.0 | 32 | 75 | 8758 | 22.6 | PASS |
| ph_ab12_A1_p40_cl_s3 | 3 | 0.0 | 32 | 78 | 9861 | 30.7 | PASS |
| ph_ab12_A3_p40_cl_s2 | 2 | 0.5 | 32 | 59 | 70341 | 28.3 | PASS |
| ph_ab12_A3_p40_cl_s3 | 3 | 0.0 | 31 | 65 | 74897 | 21.2 | PASS |
| ph_ab1_A1_p40_cl_s2 | 2 | 0.0 | 32 | 38 | 912 | 12.0 | PASS |
| ph_ab1_A1_p40_cl_s3 | 3 | 0.0 | 32 | 31 | 365 | 27.6 | PASS |
| ph_ab4_A2_p40_cl_s2 | 2 | 0.0 | 126 | 75 | 36164 | 29.6 | PASS |
| ph_ab4_A2_p40_cl_s3 | 3 | 0.5 | 131 | 73 | 31272 | 27.4 | PASS |
| ph_ab7_A1_p40_cl_s2 | 2 | 0.0 | 32 | 0 | n/a | 23.7 | PASS |
| ph_ab7_A1_p40_cl_s3 | 3 | 0.0 | 32 | 0 | n/a | 30.8 | PASS |
| ph_ab7_A3_p40_cl_s2 | 2 | 0.0 | 32 | 0 | n/a | 25.9 | PASS |
| ph_ab7_A3_p40_cl_s3 | 3 | 0.0 | 32 | 0 | n/a | 36.6 | PASS |
| ph_ab8_A1_p40_cl_s2 | 2 | 0.0 | 32 | 75 | 8758 | 22.6 | PASS |
| ph_ab8_A1_p40_cl_s3 | 3 | 0.0 | 32 | 78 | 9861 | 30.7 | PASS |
| ph_ab8_A3_p40_cl_s2 | 2 | 0.5 | 32 | 59 | 70341 | 28.3 | PASS |
| ph_ab8_A3_p40_cl_s3 | 3 | 0.0 | 31 | 65 | 74897 | 21.2 | PASS |
| ph_ab9_A1_p40_cl_s2 | 2 | 0.0 | 32 | 75 | 8758 | 22.6 | PASS |
| ph_ab9_A1_p40_cl_s3 | 3 | 0.0 | 32 | 78 | 9861 | 30.7 | PASS |
| ph_ab9_A3_p40_cl_s2 | 2 | 0.5 | 32 | 59 | 70341 | 28.3 | PASS |
| ph_ab9_A3_p40_cl_s3 | 3 | 0.0 | 31 | 65 | 74897 | 21.2 | PASS |
| ph_e1_A1_K4_d100_full_cl_s2 | 2 | 0.0 | 64 | 80 | 1059 | 25.0 | PASS |
| ph_e1_A1_K4_d100_full_cl_s3 | 3 | 0.0 | 64 | 83 | 842 | 29.9 | PASS |
| ph_e1_A1_p40_d100_full_cl_s2 | 2 | 0.0 | 32 | 31 | 434 | 14.9 | PASS |
| ph_e1_A1_p40_d100_full_cl_s3 | 3 | 0.0 | 32 | 34 | 121 | 30.4 | PASS |
| ph_e1_A2_p40_d100_full_cl_s2 | 2 | 0.0 | 126 | 75 | 36164 | 29.6 | PASS |
| ph_e1_A2_p40_d100_full_cl_s3 | 3 | 0.5 | 131 | 73 | 31272 | 27.4 | PASS |
| ph_e1_A3_K4_full_cl_s2 | 2 | 0.5 | 61 | 62 | n/a | 30.4 | PASS |
| ph_e1_A3_K4_full_cl_s3 | 3 | 0.0 | 63 | 63 | n/a | 26.6 | PASS |
| ph_e1_A3_p40_full_cl_s2 | 2 | 0.0 | 32 | 25 | n/a | 25.9 | PASS |
| ph_e1_A3_p40_full_cl_s3 | 3 | 0.0 | 31 | 29 | n/a | 36.6 | PASS |
| ph_e1_A4_p40_full_cl_s2 | 2 | 0.0 | 44 | 61 | n/a | 10.7 | PASS |
| ph_e1_A4_p40_full_cl_s3 | 3 | 0.0 | 45 | 62 | n/a | 31.6 | PASS |
| ph_e2_v150_A1_full_cl_s2 | 2 | 0.5 | 32 | 44 | 102 | 14.8 | PASS |
| ph_e2_v150_A1_full_cl_s3 | 3 | 0.0 | 32 | 38 | 250 | 19.8 | PASS |
| ph_e3_N340_A1_full_cl_s2 | 2 | 0.0 | 32 | 34 | 107 | 44.4 | PASS |
| ph_e3_N340_A1_full_cl_s3 | 3 | 0.6 | 32 | 38 | 103 | 24.1 | PASS |
| ph_e5_A1_full_cl_s2 | 2 | 0.0 | 32 | 31 | 434 | 14.9 | PASS |
| ph_e5_A1_full_cl_s3 | 3 | 0.0 | 32 | 34 | 121 | 30.4 | PASS |
| ph_e5_A3_full_cl_s2 | 2 | 0.0 | 32 | 25 | n/a | 25.9 | PASS |
| ph_e5_A3_full_cl_s3 | 3 | 0.0 | 31 | 29 | n/a | 36.6 | PASS |
| vg_ab10_A5_p40_cl_s2 | 2 | 0.0 | 27 | 93 | 12290 | 14.9 | PASS |
| vg_ab10_A5_p40_cl_s3 | 3 | 0.0 | 27 | 93 | 1368 | 25.8 | PASS |
| vg_ab11rot0_A5_p40_cl_s2 | 2 | 0.0 | 27 | 93 | 12290 | 14.9 | PASS |
| vg_ab11rot0_A5_p40_cl_s3 | 3 | 0.0 | 27 | 93 | 1368 | 25.8 | PASS |
| vg_ab11rot1_A5_p40_cl_s2 | 2 | 0.0 | 27 | 93 | 12290 | 14.9 | PASS |
| vg_ab11rot1_A5_p40_cl_s3 | 3 | 0.0 | 27 | 93 | 1368 | 25.8 | PASS |
| vg_ab12_A5_p40_cl_s2 | 2 | 0.0 | 27 | 93 | 12290 | 14.9 | PASS |
| vg_ab12_A5_p40_cl_s3 | 3 | 0.0 | 27 | 93 | 1368 | 25.8 | PASS |
| vg_ab1_A5_p40_cl_s2 | 2 | 0.0 | 27 | 81 | 4877 | 29.0 | PASS |
| vg_ab1_A5_p40_cl_s3 | 3 | 0.0 | 27 | 89 | 5905 | 33.1 | PASS |
| vg_ab1_A7_p40_cl_s2 | 2 | 0.0 | 26 | 92 | 2990 | 28.3 | PASS |
| vg_ab1_A7_p40_cl_s3 | 3 | 0.0 | 26 | 88 | 2530 | 33.8 | PASS |
| vg_ab7_A5_p40_cl_s2 | 2 | 0.0 | 27 | 0 | n/a | 17.8 | PASS |
| vg_ab7_A5_p40_cl_s3 | 3 | 0.0 | 27 | 0 | n/a | 31.4 | PASS |
| vg_ab8_A5_p40_cl_s2 | 2 | 0.0 | 27 | 93 | 12290 | 14.9 | PASS |
| vg_ab8_A5_p40_cl_s3 | 3 | 0.0 | 27 | 93 | 1368 | 25.8 | PASS |
| vg_ab9_A5_p40_cl_s2 | 2 | 0.0 | 27 | 93 | 12290 | 14.9 | PASS |
| vg_ab9_A5_p40_cl_s3 | 3 | 0.0 | 27 | 93 | 1368 | 25.8 | PASS |
| vg_e1_A5_p40_i100_full_cl_s2 | 2 | 0.0 | 27 | 93 | 12290 | 14.9 | PASS |
| vg_e1_A5_p40_i100_full_cl_s3 | 3 | 0.0 | 27 | 93 | 1368 | 25.8 | PASS |
| vg_e1_A6_p40_i100_full_cl_s2 | 2 | 0.0 | 106 | 37 | 5849 | 22.5 | PASS |
| vg_e1_A6_p40_i100_full_cl_s3 | 3 | 0.0 | 107 | 37 | 2027 | 32.8 | PASS |
| vg_e1_A7_p40_i100_full_cl_s2 | 2 | 0.0 | 26 | 92 | 2384 | 21.1 | PASS |
| vg_e1_A7_p40_i100_full_cl_s3 | 3 | 0.0 | 26 | 96 | 788 | 35.0 | PASS |
| vg_e1_A8_p40_i100_full_cl_s2 | 2 | 0.0 | 106 | 36 | 6463 | 12.3 | PASS |
| vg_e1_A8_p40_i100_full_cl_s3 | 3 | 0.0 | 107 | 37 | 9870 | 27.4 | PASS |
| vg_e2_v150_A5_full_cl_s2 | 2 | 0.0 | 40 | 88 | 6815 | 16.0 | PASS |
| vg_e2_v150_A5_full_cl_s3 | 3 | 0.0 | 40 | 88 | 11710 | 17.7 | PASS |
| vg_e3_N340_A5_full_cl_s2 | 2 | 0.0 | 27 | 89 | 2289 | 40.3 | PASS |
| vg_e3_N340_A5_full_cl_s3 | 3 | 0.0 | 27 | 89 | 5234 | 38.9 | PASS |
| vg_e5_A5_full_cl_s2 | 2 | 0.0 | 27 | 93 | 12290 | 14.9 | PASS |
| vg_e5_A5_full_cl_s3 | 3 | 0.0 | 27 | 93 | 1368 | 25.8 | PASS |
| vg_e5_A7_full_cl_s2 | 2 | 0.0 | 26 | 92 | 2384 | 21.1 | PASS |
| vg_e5_A7_full_cl_s3 | 3 | 0.0 | 26 | 96 | 788 | 35.0 | PASS |

## Ablations: ablated arm against the full arm, judged on the arm's own metric (requirement 2: no ablated arm above full)
| ablation | cell | seed | metric | full | ablated | expected effect | result |
|---|---|---|---|---|---|---|---|
| AB10 | A1 p40 cl | 2 | contained % / UFCR % | 31 / 100.0 | 34 / 100.0 | ablated no better | FAIL |
| AB10 | A1 p40 cl | 3 | contained % / UFCR % | 34 / 100.0 | 34 / 100.0 | ablated no better | PASS |
| AB10 | A2 p40 cl | 2 | contained % / UFCR % | 75 / 0.0 | 77 / 0.0 | ablated no better | FAIL |
| AB10 | A2 p40 cl | 3 | contained % / UFCR % | 73 / 0.0 | 70 / 0.0 | ablated no better | PASS |
| AB12 | A1 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB12 | A1 p40 cl | 3 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB12 | A3 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB12 | A3 p40 cl | 3 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB1 | A1 p40 cl | 2 | M4 ms / contained % | 434 / 31 | 912 / 38 | ablated no better | FAIL |
| AB1 | A1 p40 cl | 3 | M4 ms / contained % | 121 / 34 | 365 / 31 | ablated no better | PASS |
| AB1 | A1 p40 do | 2 | M1 | 0.990 | 0.938 | ablated below full | PASS |
| AB1 | A1 p40 do | 3 | M1 | 0.982 | 0.934 | ablated below full | PASS |
| AB1 | A2 p40 do | 2 | M1 | 0.958 | 0.519 | ablated below full | PASS |
| AB1 | A2 p40 do | 3 | M1 | 0.955 | 0.557 | ablated below full | PASS |
| AB4 | A2 p40 cl | 2 | M7 B / M10 timestamps exposed | 209427 / 0 | 107027 / 13413 | fewer proof bytes, exposed values | PASS |
| AB4 | A2 p40 cl | 3 | M7 B / M10 timestamps exposed | 209427 / 0 | 107027 / 9808 | fewer proof bytes, exposed values | PASS |
| AB7 | A1 p40 cl | 2 | contained % / M4 ms | 31 / 434 | 0 / n/a | ablated contains less | PASS |
| AB7 | A1 p40 cl | 3 | contained % / M4 ms | 34 / 121 | 0 / n/a | ablated contains less | PASS |
| AB7 | A3 p40 cl | 2 | contained % / M4 ms | 25 / n/a | 0 / n/a | ablated contains less | PASS |
| AB7 | A3 p40 cl | 3 | contained % / M4 ms | 29 / n/a | 0 / n/a | ablated contains less | PASS |
| AB8 | A1 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB8 | A1 p40 cl | 3 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB8 | A3 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB8 | A3 p40 cl | 3 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB9 | A1 p40 cl | 2 | failover events / M5 ms | 2 / 12 | 0 / 0 | ablated no failover | PASS |
| AB9 | A1 p40 cl | 3 | failover events / M5 ms | 2 / 12 | 0 / 0 | ablated no failover | PASS |
| AB9 | A3 p40 cl | 2 | failover events / M5 ms | 2 / 12 | 0 / 0 | ablated no failover | PASS |
| AB9 | A3 p40 cl | 3 | failover events / M5 ms | 2 / 12 | 0 / 0 | ablated no failover | PASS |
| AB10 | A5 p40 cl | 2 | contained % / UFCR % | 93 / 100.0 | 93 / 100.0 | ablated no better | PASS |
| AB10 | A5 p40 cl | 3 | contained % / UFCR % | 93 / 100.0 | 93 / 100.0 | ablated no better | PASS |
| AB12 | A5 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB12 | A5 p40 cl | 3 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB1 | A5 p40 cl | 2 | M4 ms / contained % | 12290 / 93 | 4877 / 81 | ablated no better | FAIL |
| AB1 | A5 p40 cl | 3 | M4 ms / contained % | 1368 / 93 | 5905 / 89 | ablated no better | PASS |
| AB1 | A5 p40 do | 2 | M1 | 0.519 | 0.533 | ablated below full | FAIL (ablated above full) |
| AB1 | A5 p40 do | 3 | M1 | 0.646 | 0.538 | ablated below full | PASS |
| AB1 | A7 p40 cl | 2 | M4 ms / contained % | 2384 / 92 | 2990 / 92 | ablated no better | PASS |
| AB1 | A7 p40 cl | 3 | M4 ms / contained % | 788 / 96 | 2530 / 88 | ablated no better | PASS |
| AB1 | A7 p40 do | 2 | M1 | 0.815 | 0.836 | ablated below full | FAIL (ablated above full) |
| AB1 | A7 p40 do | 3 | M1 | 0.874 | 0.872 | ablated below full | PASS |
| AB6 | A7 p40 do | 2 | M1 | 0.815 | 0.510 | ablated below full | PASS |
| AB6 | A7 p40 do | 3 | M1 | 0.874 | 0.464 | ablated below full | PASS |
| AB6 | A8 p40 do | 2 | M1 | 0.981 | 0.819 | ablated below full | PASS |
| AB6 | A8 p40 do | 3 | M1 | 0.979 | 0.765 | ablated below full | PASS |
| AB7 | A5 p40 cl | 2 | contained % / M4 ms | 93 / 12290 | 0 / n/a | ablated contains less | PASS |
| AB7 | A5 p40 cl | 3 | contained % / M4 ms | 93 / 1368 | 0 / n/a | ablated contains less | PASS |
| AB8 | A5 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB8 | A5 p40 cl | 3 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB9 | A5 p40 cl | 2 | failover events / M5 ms | 0 / 0 | 0 / 0 | ablated no failover | FAIL |
| AB9 | A5 p40 cl | 3 | failover events / M5 ms | 0 / 0 | 0 / 0 | ablated no failover | FAIL |
| AB11 | A1 p40 cl | 2 | revoked-key reuse accepted / attempted | 0.000 (rotation on) | 1.000 (rotation off) | rotation off accepts more | PASS |
| AB11 | A1 p40 cl | 3 | revoked-key reuse accepted / attempted | 0.000 (rotation on) | 1.000 (rotation off) | rotation off accepts more | PASS |
| AB13 | A1 10 km/h 21 ms | 2 | M1 adaptive / static | 0.627 | 0.320 | static not above adaptive (tie allowed at 60) | PASS |
| AB13 | A1 10 km/h 21 ms | 3 | M1 adaptive / static | 0.634 | 0.326 | static not above adaptive (tie allowed at 60) | PASS |
| AB13 | A1 60 km/h 21 ms | 2 | M1 adaptive / static | 0.568 | 0.308 | static not above adaptive (tie allowed at 60) | PASS |
| AB13 | A1 60 km/h 21 ms | 3 | M1 adaptive / static | 0.614 | 0.141 | static not above adaptive (tie allowed at 60) | PASS |
| AB11 | A5 p40 cl | 2 | revoked-key reuse accepted / attempted | 0.000 (rotation on) | 1.000 (rotation off) | rotation off accepts more | PASS |
| AB11 | A5 p40 cl | 3 | revoked-key reuse accepted / attempted | 0.000 (rotation on) | 1.000 (rotation off) | rotation off accepts more | PASS |

### NEXUS N3 layers, each judged by what it protects
| layer | cell | seed | metric | full | ablated | result |
|---|---|---|---|---|---|---|
| No-Crypto | A1 | 2 | M7 B / M10 exposed | 209427 / 0 | 64 / 199645 | PASS |
| No-Crypto | A1 | 3 | M7 B / M10 exposed | 209427 / 0 | 64 / 199613 | PASS |
| No-LSTM | A3 | 2 | M1 | 1.000 | 1.000 | PASS |
| No-LSTM | A3 | 3 | M1 | 1.000 | 1.000 | PASS |
| No-LSTM | A6 | 2 | M1 | 0.905 | 0.470 | PASS |
| No-LSTM | A6 | 3 | M1 | 0.911 | 0.528 | PASS |
| No-ZeroTrust | A1 | 2 | UFCR % / honest % / contained % | 100.0 / 0.0 / 66 | 0.0 / 0.0 / 56 | PASS |
| No-ZeroTrust | A1 | 3 | UFCR % / honest % / contained % | 100.0 / 0.0 / 59 | 0.0 / 0.0 / 56 | PASS |

## Sweeps: direction along the axis (requirements 3 and 4; end points and middle only)
| sweep | variant | seed | points (x: M1) | monotone / dip |
|---|---|---|---|---|
| nx n2 | S1 | 2 | 100: 0.969, 340: 0.984 | rises |
| nx n2 | S1 | 3 | 100: 0.985, 340: 0.972 | falls |
| nx n2 | S5 | 2 | 100: 0.664, 340: 0.516 | falls |
| nx n2 | S5 | 3 | 100: 0.622, 340: 0.523 | falls |
| ph e2 | S1 | 2 | v10: 0.968, v150: 0.973 | flat (<0.005) |
| ph e2 | S1 | 3 | v10: 0.959, v150: 0.968 | rises |
| ph e2 | S3 | 2 | v10: 1.000, v150: 0.972 | falls |
| ph e2 | S3 | 3 | v10: 1.000, v150: 0.973 | falls |
| ph e3 | S1 | 2 | N100: 0.976, N340: 0.968 | falls |
| ph e3 | S1 | 3 | N100: 0.979, N340: 0.966 | falls |
| ph e3 | S3 | 2 | N100: 1.000, N340: 0.945 | falls |
| ph e3 | S3 | 3 | N100: 1.000, N340: 0.945 | falls |
| ph e4 | S1 | 2 | r0p1: 0.982, r1p0: 0.990 | rises |
| ph e4 | S1 | 3 | r0p1: 0.962, r1p0: 0.982 | rises |
| vg e2 | S5 | 2 | v10: 0.852, v150: 0.518 | falls |
| vg e2 | S5 | 3 | v10: 0.861, v150: 0.550 | falls |
| vg e2 | S6 | 2 | v10: 0.980, v150: 0.897 | falls |
| vg e2 | S6 | 3 | v10: 0.982, v150: 0.904 | falls |
| vg e3 | S5 | 2 | N100: 0.730, N340: 0.497 | falls |
| vg e3 | S5 | 3 | N100: 0.671, N340: 0.550 | falls |
| vg e3 | S6 | 2 | N100: 0.903, N340: 0.932 | rises |
| vg e3 | S6 | 3 | N100: 0.902, N340: 0.904 | flat (<0.005) |
| vg e4 | S5 | 2 | aoei10: 0.331, aoei100: 0.463 | rises |
| vg e4 | S5 | 3 | aoei10: 0.311, aoei100: 0.548 | rises |
| vg e4 | S6 | 2 | aoei10: 0.732, aoei100: 0.945 | rises |
| vg e4 | S6 | 3 | aoei10: 0.679, aoei100: 0.878 | rises |

## Hydra: breach rate per configuration (control plane over K, data plane over p = 30 %); requirement: 'both' at or above 'compromise only'
| variant | point | seed | neither | mobility only | compromise only | both | both >= compromise |
|---|---|---|---|---|---|---|---|
| A1 | K1 | 2 | 0.0259 | 0.0032 | 0.0341 | 0.0533 | PASS |
| A1 | K1 | 3 | 0.0290 | 0.0023 | 0.0405 | 0.0602 | PASS |
| A1 | K4 | 2 | 0.2036 | 0.0166 | 0.2857 | 0.2988 | PASS |
| A1 | K4 | 3 | 0.1993 | 0.0151 | 0.2818 | 0.2913 | PASS |
| A3 | K4 | 2 | 0.0763 | 0.0000 | 0.1234 | 0.1358 | PASS |
| A3 | K4 | 3 | 0.0799 | 0.0000 | 0.1249 | 0.1376 | PASS |
| A2 | p30 | 2 | 0.0029 | 0.0300 | 0.1209 | 0.1310 | PASS |
| A2 | p30 | 3 | 0.0051 | 0.0293 | 0.1708 | 0.1313 | FAIL |
| A6 | p30 | 2 | 0.0795 | 0.3964 | 1.0000 | 0.9566 | FAIL |
| A6 | p30 | 3 | 0.0838 | 0.4155 | 1.0000 | 1.0000 | PASS |
