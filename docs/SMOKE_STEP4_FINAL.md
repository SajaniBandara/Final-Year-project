# Smoke on the audit branch (build ), seeds 2 and 3, 181 s, nothing on seed 1

316 of 424 runs finished clean, 0 with a non-zero exit. Generated 2026-10-24 21:21.

Scoring: each paper's own detector family (event_scorer default); baselines ride in the full run. p = 100 shows DR only. A smoke checks direction, not final magnitudes.

## Delay family (A1, A2): full (own family) against TAP, detection only, SOTA cells (Exp 1 / N1 / Exp 5 / Exp 2-4 end points)
| tag | seed | M1 full | DR | FPR | M1 TAP | TTD full (ms) | TTD TAP (ms) | full above baseline | system FPR |
|---|---|---|---|---|---|---|---|---|---|
| nx_n1_A1_p40_full_do_s2 | 2 | 0.906 | 0.968 | 0.0162 | 0.793 | 0 | 0 | PASS | 0.0358 |
| nx_n1_A2_p40_full_do_s2 | 2 | 0.921 | 0.967 | 0.0282 | 0.642 | 0 | 0 | PASS | 0.0364 |
| nx_n2_N100_A1_full_do_s2 | 2 | 0.869 | 0.945 | 0.0121 | 0.788 | 0 | 0 | PASS | 0.0217 |
| nx_n2_N100_A1_full_do_s3 | 3 | 0.885 | 0.952 | 0.0111 | 0.818 | 0 | 0 | PASS | 0.0212 |
| nx_n2_N160_A1_full_do_s2 | 2 | 0.904 | 0.964 | 0.0160 | 0.772 | 0 | 0 | PASS | 0.0355 |
| nx_n2_N220_A1_full_do_s2 | 2 | 0.913 | 0.970 | 0.0176 | 0.787 | 0 | 0 | PASS | 0.0434 |
| nx_n2_N280_A1_full_do_s2 | 2 | 0.880 | 0.953 | 0.0166 | 0.744 | 0 | 0 | PASS | 0.0524 |
| ph_e1_A1_K1_d100_full_do_s2 | 2 | 0.904 | 0.964 | 0.0038 | 0.760 | 0 | 0 | PASS | 0.0227 |
| ph_e1_A1_K1_d100_full_do_s3 | 3 | 0.937 | 0.975 | 0.0030 | 0.859 | 0 | 0 | PASS | 0.0264 |
| ph_e1_A1_K4_d100_full_do_s2 | 2 | 0.914 | 0.973 | 0.0236 | 0.792 | 0 | 0 | PASS | 0.0334 |
| ph_e1_A1_K4_d100_full_do_s3 | 3 | 0.925 | 0.979 | 0.0216 | 0.805 | 0 | 0 | PASS | 0.0330 |
| ph_e1_A1_p40_d100_full_do_s2 | 2 | 0.926 | 0.972 | 0.0064 | 0.827 | 0 | 0 | PASS | 0.0267 |
| ph_e1_A1_p40_d100_full_do_s3 | 3 | 0.880 | 0.963 | 0.0107 | 0.794 | 0 | 0 | PASS | 0.0331 |
| ph_e1_A2_p40_d100_full_do_s2 | 2 | 0.934 | 0.971 | 0.0181 | 0.692 | 0 | 0 | PASS | 0.0229 |
| ph_e1_A2_p40_d100_full_do_s3 | 3 | 0.934 | 0.965 | 0.0176 | 0.682 | 0 | 0 | PASS | 0.0256 |
| ph_e2_v100_A1_full_do_s2 | 2 | 0.830 | 0.836 | 0.0203 | 0.741 | 0 | 0 | PASS | 0.0318 |
| ph_e2_v100_A1_full_do_s3 | 3 | 0.840 | 0.835 | 0.0171 | 0.745 | 0 | 0 | PASS | 0.0258 |
| ph_e2_v100_A2_full_do_s2 | 2 | 0.698 | 0.672 | 0.0216 | 0.586 | 0 | 0 | PASS | 0.0303 |
| ph_e2_v100_A2_full_do_s3 | 3 | 0.706 | 0.688 | 0.0225 | 0.574 | 0 | 0 | PASS | 0.0328 |
| ph_e2_v10_A1_full_do_s2 | 2 | 0.931 | 0.963 | 0.0151 | 0.737 | 0 | 0 | PASS | 0.0333 |
| ph_e2_v10_A1_full_do_s3 | 3 | 0.918 | 0.979 | 0.0239 | 0.736 | 0 | 0 | PASS | 0.0412 |
| ph_e2_v10_A2_full_do_s2 | 2 | 0.604 | 0.688 | 0.0093 | 0.442 | 0 | 0 | PASS | 0.0301 |
| ph_e2_v10_A2_full_do_s3 | 3 | 0.503 | 0.679 | 0.0175 | 0.423 | 0 | 0 | PASS | 0.0418 |
| ph_e2_v130_A1_full_do_s2 | 2 | 0.828 | 0.825 | 0.0192 | 0.738 | 0 | 0 | PASS | 0.0297 |
| ph_e2_v130_A1_full_do_s3 | 3 | 0.839 | 0.843 | 0.0194 | 0.762 | 0 | 0 | PASS | 0.0312 |
| ph_e2_v130_A2_full_do_s2 | 2 | 0.705 | 0.701 | 0.0274 | 0.566 | 0 | 0 | PASS | 0.0367 |
| ph_e2_v130_A2_full_do_s3 | 3 | 0.737 | 0.733 | 0.0250 | 0.571 | 0 | 0 | PASS | 0.0336 |
| ph_e2_v150_A1_full_do_s2 | 2 | 0.842 | 0.842 | 0.0165 | 0.753 | 0 | 0 | PASS | 0.0306 |
| ph_e2_v150_A1_full_do_s3 | 3 | 0.856 | 0.858 | 0.0156 | 0.758 | 0 | 0 | PASS | 0.0277 |
| ph_e2_v150_A2_full_do_s2 | 2 | 0.721 | 0.714 | 0.0258 | 0.564 | 0 | 0 | PASS | 0.0356 |
| ph_e2_v150_A2_full_do_s3 | 3 | 0.716 | 0.709 | 0.0267 | 0.571 | 0 | 0 | PASS | 0.0389 |
| ph_e2_v40_A1_full_do_s2 | 2 | 0.914 | 0.973 | 0.0224 | 0.726 | 0 | 0 | PASS | 0.0371 |
| ph_e2_v40_A1_full_do_s3 | 3 | 0.914 | 0.976 | 0.0231 | 0.740 | 0 | 0 | PASS | 0.0424 |
| ph_e2_v40_A2_full_do_s2 | 2 | 0.715 | 0.741 | 0.0205 | 0.591 | 0 | 0 | PASS | 0.0337 |
| ph_e2_v40_A2_full_do_s3 | 3 | 0.699 | 0.688 | 0.0169 | 0.599 | 0 | 0 | PASS | 0.0287 |
| ph_e2_v70_A1_full_do_s2 | 2 | 0.872 | 0.904 | 0.0202 | 0.784 | 0 | 0 | PASS | 0.0302 |
| ph_e2_v70_A1_full_do_s3 | 3 | 0.869 | 0.901 | 0.0198 | 0.769 | 0 | 0 | PASS | 0.0309 |
| ph_e2_v70_A2_full_do_s2 | 2 | 0.695 | 0.664 | 0.0191 | 0.570 | 0 | 0 | PASS | 0.0293 |
| ph_e2_v70_A2_full_do_s3 | 3 | 0.673 | 0.642 | 0.0208 | 0.564 | 0 | 0 | PASS | 0.0302 |
| ph_e3_N100_A1_full_do_s2 | 2 | 0.914 | 0.947 | 0.0045 | 0.853 | 0 | 0 | PASS | 0.0144 |
| ph_e3_N100_A1_full_do_s3 | 3 | 0.896 | 0.941 | 0.0061 | 0.856 | 0 | 0 | PASS | 0.0163 |
| ph_e3_N280_A1_full_do_s2 | 2 | 0.852 | 0.967 | 0.0153 | 0.787 | 0 | 0 | PASS | 0.0449 |
| ph_e3_N280_A1_full_do_s3 | 3 | 0.894 | 0.984 | 0.0110 | 0.788 | 0 | 0 | PASS | 0.0450 |
| ph_e4_r0p1_A1_full_do_s2 | 2 | 0.893 | 0.971 | 0.0033 | 0.748 | 0 | 0 | PASS | 0.0247 |
| ph_e4_r1p0_A1_full_do_s2 | 2 | 0.927 | 0.972 | 0.0063 | 0.830 | 0 | 0 | PASS | 0.0266 |
| ph_e4_r1p0_A1_full_do_s3 | 3 | 0.880 | 0.963 | 0.0107 | 0.794 | 0 | 0 | PASS | 0.0331 |
| ph_e5_A1_full_do_s2 | 2 | 0.927 | 0.972 | 0.0063 | 0.830 | 0 | 0 | PASS | 0.0266 |
| ph_e5_A1_full_do_s3 | 3 | 0.880 | 0.963 | 0.0107 | 0.794 | 0 | 0 | PASS | 0.0331 |

**Requirement 1 (full above TAP), smoke:** 48 of 48 cells.

## Flow-table family (A3, A4): full (own family) against SFTO-Guard, detection only, SOTA cells (Exp 1 / N1 / Exp 5 / Exp 2-4 end points)
| tag | seed | M1 full | DR | FPR | M1 SFTO-Guard | TTD full (ms) | TTD SFTO-Guard (ms) | full above baseline | system FPR |
|---|---|---|---|---|---|---|---|---|---|
| nx_n1_A3_p40_full_do_s2 | 2 | 1.000 | 1.000 | 0.0000 | 0.992 | 0 | 0 | PASS | 0.0187 |
| nx_n1_A3_p40_full_do_s3 | 3 | 1.000 | 1.000 | 0.0002 | 0.992 | 0 | 0 | PASS | 0.0194 |
| nx_n1_A4_p40_full_do_s2 | 2 | 0.665 | 0.882 | 0.0000 | 0.546 | 998 | 0 | PASS | 0.0043 |
| ph_e1_A3_K1_full_do_s2 | 2 | 0.985 | 1.000 | 0.0073 | 0.979 | 0 | 0 | PASS | 0.0197 |
| ph_e1_A3_K1_full_do_s3 | 3 | 0.980 | 1.000 | 0.0101 | 0.976 | 0 | 0 | PASS | 0.0246 |
| ph_e1_A3_K4_full_do_s2 | 2 | n/a | 1.000 | n/a | n/a | 0 | 0 | PASS | 0.0000 |
| ph_e1_A3_p40_full_do_s2 | 2 | 0.990 | 1.000 | 0.0103 | 0.980 | 0 | 0 | PASS | 0.0237 |
| ph_e1_A3_p40_full_do_s3 | 3 | 0.985 | 1.000 | 0.0151 | 0.978 | 0 | 0 | PASS | 0.0306 |
| ph_e1_A4_p40_full_do_s2 | 2 | 0.690 | 0.685 | 0.0000 | 0.681 | 998 | 0 | PASS | 0.0003 |
| ph_e1_A4_p40_full_do_s3 | 3 | 0.731 | 0.722 | 0.0000 | 0.712 | 998 | 0 | PASS | 0.0000 |
| ph_e2_v10_A3_full_do_s2 | 2 | 1.000 | 1.000 | 0.0000 | 0.993 | 0 | 0 | PASS | 0.0219 |
| ph_e2_v10_A3_full_do_s3 | 3 | 1.000 | 1.000 | 0.0000 | 0.993 | 0 | 0 | PASS | 0.0235 |
| ph_e2_v150_A3_full_do_s2 | 2 | 1.000 | 1.000 | 0.0000 | 0.992 | 0 | 0 | PASS | 0.0144 |
| ph_e2_v150_A3_full_do_s3 | 3 | 1.000 | 1.000 | 0.0000 | 0.992 | 0 | 0 | PASS | 0.0141 |
| ph_e3_N100_A3_full_do_s2 | 2 | 1.000 | 1.000 | 0.0000 | 0.993 | 0 | 0 | PASS | 0.0160 |
| ph_e3_N100_A3_full_do_s3 | 3 | 1.000 | 1.000 | 0.0000 | 0.993 | 0 | 0 | PASS | 0.0178 |
| ph_e3_N280_A3_full_do_s2 | 2 | 0.972 | 1.000 | 0.0285 | 0.969 | 0 | 0 | PASS | 0.0625 |
| ph_e3_N280_A3_full_do_s3 | 3 | 0.973 | 1.000 | 0.0274 | 0.969 | 0 | 0 | PASS | 0.0520 |
| ph_e3_N280_A4_full_do_s2 | 2 | 0.846 | 0.859 | 0.0000 | 0.831 | 998 | 0 | PASS | 0.0000 |
| ph_e3_N280_A4_full_do_s3 | 3 | 0.843 | 0.857 | 0.0000 | 0.826 | 998 | 0 | PASS | 0.0000 |
| ph_e4_A3_full_do_s2 | 2 | 0.990 | 1.000 | 0.0103 | 0.980 | 0 | 0 | PASS | 0.0244 |
| ph_e4_A3_full_do_s3 | 3 | 0.985 | 1.000 | 0.0151 | 0.978 | 0 | 0 | PASS | 0.0306 |
| ph_e4_A4_full_do_s2 | 2 | 0.690 | 0.685 | 0.0000 | 0.681 | 998 | 0 | PASS | 0.0003 |
| ph_e4_A4_full_do_s3 | 3 | 0.731 | 0.722 | 0.0000 | 0.712 | 998 | 0 | PASS | 0.0000 |
| ph_e5_A3_full_do_s2 | 2 | 0.990 | 1.000 | 0.0103 | 0.980 | 0 | 0 | PASS | 0.0244 |
| ph_e5_A3_full_do_s3 | 3 | 0.985 | 1.000 | 0.0151 | 0.978 | 0 | 0 | PASS | 0.0306 |

**Requirement 1 (full above SFTO-Guard), smoke:** 26 of 26 cells.

## Hidden-forwarding family (A5-A8): full (own family) against eFADE, detection only, SOTA cells (Exp 1 / N1 / Exp 5 / Exp 2-4 end points)
| tag | seed | M1 full | DR | FPR | M1 eFADE | TTD full (ms) | TTD eFADE (ms) | full above baseline | system FPR |
|---|---|---|---|---|---|---|---|---|---|
| nx_n1_A5_p40_full_do_s2 | 2 | 0.413 | 0.412 | 0.0120 | 0.044 | 0 | 6000 | PASS | 0.0148 |
| nx_n1_A6_p40_full_do_s2 | 2 | 0.872 | 0.841 | 0.0101 | 0.272 | 0 | 0 | PASS | 0.0128 |
| nx_n1_A7_p40_full_do_s2 | 2 | 0.721 | 0.878 | 0.0139 | 0.043 | 0 | 3883 | PASS | 0.0181 |
| nx_n1_A8_p40_full_do_s2 | 2 | 0.962 | 0.977 | 0.0075 | 0.230 | 0 | 0 | PASS | 0.0089 |
| nx_n2_N100_A5_full_do_s2 | 2 | 0.585 | 0.665 | 0.0109 | 0.015 | 0 | 0 | PASS | 0.0128 |
| nx_n2_N280_A5_full_do_s2 | 2 | 0.491 | 0.694 | 0.0253 | 0.090 | 0 | 714 | PASS | 0.0449 |
| vg_e1_A5_K1_full_do_s2 | 2 | 0.400 | 0.679 | 0.0131 | 0.071 | 0 | 1000 | PASS | 0.0220 |
| vg_e1_A5_K4_full_do_s2 | 2 | 0.508 | 0.476 | 0.0106 | 0.090 | 0 | 7000 | PASS | 0.0207 |
| vg_e1_A5_p40_i100_full_do_s2 | 2 | 0.393 | 0.457 | 0.0102 | 0.053 | 0 | 8371 | PASS | 0.0197 |
| vg_e1_A6_p40_i100_full_do_s2 | 2 | 0.940 | 0.924 | 0.0043 | 0.319 | 0 | 0 | PASS | 0.0080 |
| vg_e1_A7_K1_full_do_s2 | 2 | 0.488 | 0.764 | 0.0104 | 0.009 | 0 | 10000 | PASS | 0.0194 |
| vg_e1_A7_K4_full_do_s2 | 2 | 0.698 | 0.750 | 0.0115 | 0.044 | 0 | 6796 | PASS | 0.0197 |
| vg_e1_A7_p40_i100_full_do_s2 | 2 | 0.546 | 0.713 | 0.0112 | 0.065 | 0 | 1000 | PASS | 0.0203 |
| vg_e1_A8_p40_i100_full_do_s2 | 2 | 0.966 | 0.976 | 0.0043 | 0.213 | 0 | 0 | PASS | 0.0082 |
| vg_e2_v100_A5_full_do_s3 | 3 | 0.497 | 0.414 | 0.0096 | 0.160 | 0 | 11328 | PASS | 0.0111 |
| vg_e2_v100_A6_full_do_s2 | 2 | 0.777 | 0.696 | 0.0056 | 0.190 | 0 | 0 | PASS | 0.0069 |
| vg_e2_v100_A7_full_do_s2 | 2 | 0.786 | 0.821 | 0.0094 | 0.166 | 0 | 889 | PASS | 0.0110 |
| vg_e2_v100_A7_full_do_s3 | 3 | 0.774 | 0.826 | 0.0116 | 0.126 | 0 | 1949 | PASS | 0.0136 |
| vg_e2_v100_A8_full_do_s2 | 2 | 0.941 | 0.918 | 0.0027 | 0.142 | 0 | 0 | PASS | 0.0034 |
| vg_e2_v100_A8_full_do_s3 | 3 | 0.935 | 0.911 | 0.0037 | 0.145 | 0 | 0 | PASS | 0.0056 |
| vg_e2_v10_A5_full_do_s2 | 2 | 0.741 | 0.836 | 0.0160 | 0.116 | 0 | 7000 | PASS | 0.0213 |
| vg_e2_v10_A5_full_do_s3 | 3 | 0.694 | 0.792 | 0.0189 | 0.180 | 0 | 11500 | PASS | 0.0265 |
| vg_e2_v10_A6_full_do_s2 | 2 | 0.970 | 0.971 | 0.0038 | 0.283 | 0 | 0 | PASS | 0.0069 |
| vg_e2_v10_A7_full_do_s2 | 2 | 0.731 | 0.907 | 0.0232 | 0.120 | 0 | 12000 | PASS | 0.0294 |
| vg_e2_v10_A7_full_do_s3 | 3 | 0.768 | 0.940 | 0.0219 | 0.132 | 0 | 9500 | PASS | 0.0267 |
| vg_e2_v10_A8_full_do_s2 | 2 | 0.979 | 0.984 | 0.0047 | 0.217 | 0 | 0 | PASS | 0.0088 |
| vg_e2_v10_A8_full_do_s3 | 3 | 0.976 | 0.980 | 0.0047 | 0.176 | 0 | 0 | PASS | 0.0084 |
| vg_e2_v130_A5_full_do_s2 | 2 | 0.533 | 0.489 | 0.0116 | 0.171 | 0 | 2000 | PASS | 0.0131 |
| vg_e2_v130_A5_full_do_s3 | 3 | 0.545 | 0.503 | 0.0121 | 0.161 | 0 | 1449 | PASS | 0.0135 |
| vg_e2_v130_A6_full_do_s2 | 2 | 0.707 | 0.602 | 0.0049 | 0.154 | 0 | 0 | PASS | 0.0059 |
| vg_e2_v130_A7_full_do_s2 | 2 | 0.806 | 0.863 | 0.0104 | 0.150 | 0 | 2762 | PASS | 0.0118 |
| vg_e2_v130_A7_full_do_s3 | 3 | 0.769 | 0.820 | 0.0117 | 0.140 | 0 | 4000 | PASS | 0.0126 |
| vg_e2_v130_A8_full_do_s2 | 2 | 0.928 | 0.898 | 0.0031 | 0.064 | 0 | 0 | PASS | 0.0040 |
| vg_e2_v130_A8_full_do_s3 | 3 | 0.925 | 0.891 | 0.0028 | 0.082 | 0 | 0 | PASS | 0.0036 |
| vg_e2_v150_A5_full_do_s2 | 2 | 0.467 | 0.388 | 0.0101 | 0.125 | 3852 | 2000 | PASS | 0.0118 |
| vg_e2_v150_A5_full_do_s3 | 3 | 0.472 | 0.398 | 0.0105 | 0.150 | 0 | 1335 | PASS | 0.0125 |
| vg_e2_v150_A6_full_do_s2 | 2 | 0.689 | 0.572 | 0.0034 | 0.149 | 0 | 0 | PASS | 0.0047 |
| vg_e2_v150_A7_full_do_s2 | 2 | 0.775 | 0.815 | 0.0104 | 0.152 | 0 | 1422 | PASS | 0.0118 |
| vg_e2_v150_A7_full_do_s3 | 3 | 0.795 | 0.839 | 0.0103 | 0.108 | 0 | 6720 | PASS | 0.0112 |
| vg_e2_v150_A8_full_do_s2 | 2 | 0.938 | 0.912 | 0.0029 | 0.129 | 0 | 0 | PASS | 0.0033 |
| vg_e2_v150_A8_full_do_s3 | 3 | 0.930 | 0.908 | 0.0047 | 0.141 | 0 | 0 | PASS | 0.0055 |
| vg_e2_v40_A5_full_do_s2 | 2 | 0.485 | 0.480 | 0.0175 | 0.108 | 0 | 10000 | PASS | 0.0219 |
| vg_e2_v40_A5_full_do_s3 | 3 | 0.538 | 0.526 | 0.0161 | 0.141 | 0 | 19000 | PASS | 0.0197 |
| vg_e2_v40_A6_full_do_s2 | 2 | 0.917 | 0.904 | 0.0063 | 0.233 | 0 | 0 | PASS | 0.0086 |
| vg_e2_v40_A7_full_do_s2 | 2 | 0.737 | 0.873 | 0.0192 | 0.130 | 0 | 10000 | PASS | 0.0240 |
| vg_e2_v40_A7_full_do_s3 | 3 | 0.791 | 0.880 | 0.0139 | 0.189 | 0 | 6000 | PASS | 0.0180 |
| vg_e2_v40_A8_full_do_s2 | 2 | 0.968 | 0.975 | 0.0070 | 0.213 | 0 | 0 | PASS | 0.0097 |
| vg_e2_v40_A8_full_do_s3 | 3 | 0.969 | 0.970 | 0.0053 | 0.212 | 0 | 0 | PASS | 0.0078 |
| vg_e2_v70_A5_full_do_s2 | 2 | 0.522 | 0.452 | 0.0103 | 0.112 | 0 | 898 | PASS | 0.0136 |
| vg_e2_v70_A5_full_do_s3 | 3 | 0.532 | 0.457 | 0.0103 | 0.098 | 0 | 2000 | PASS | 0.0133 |
| vg_e2_v70_A6_full_do_s2 | 2 | 0.862 | 0.822 | 0.0055 | 0.197 | 0 | 0 | PASS | 0.0073 |
| vg_e2_v70_A7_full_do_s2 | 2 | 0.821 | 0.881 | 0.0103 | 0.109 | 0 | 7000 | PASS | 0.0126 |
| vg_e2_v70_A7_full_do_s3 | 3 | 0.812 | 0.879 | 0.0112 | 0.102 | 0 | 2939 | PASS | 0.0144 |
| vg_e2_v70_A8_full_do_s2 | 2 | 0.954 | 0.943 | 0.0039 | 0.164 | 0 | 0 | PASS | 0.0049 |
| vg_e2_v70_A8_full_do_s3 | 3 | 0.952 | 0.946 | 0.0052 | 0.139 | 0 | 0 | PASS | 0.0064 |
| vg_e3_N100_A5_full_do_s2 | 2 | 0.486 | 0.677 | 0.0135 | 0.029 | 0 | 0 | PASS | 0.0155 |
| vg_e3_N100_A6_full_do_s2 | 2 | 0.906 | 0.874 | 0.0050 | 0.347 | 0 | 0 | PASS | 0.0058 |
| vg_e3_N160_A6_full_do_s2 | 2 | 0.921 | 0.896 | 0.0050 | 0.377 | 0 | 0 | PASS | 0.0059 |
| vg_e3_N220_A6_full_do_s2 | 2 | 0.949 | 0.945 | 0.0060 | 0.403 | 0 | 0 | PASS | 0.0092 |
| vg_e3_N280_A5_full_do_s2 | 2 | 0.362 | 0.464 | 0.0140 | 0.012 | 0 | 6000 | PASS | 0.0319 |
| vg_e3_N280_A6_full_do_s2 | 2 | 0.949 | 0.938 | 0.0048 | 0.399 | 0 | 0 | PASS | 0.0110 |
| vg_e4d_dist000_A5_full_do_s2 | 2 | 0.356 | 0.453 | 0.0134 | 0.010 | 0 | 0 | PASS | 0.0220 |
| vg_e4d_dist000_A5_full_do_s3 | 3 | 0.248 | 0.239 | 0.0085 | 0.051 | 0 | 28061 | PASS | 0.0218 |
| vg_e4d_dist000_A6_full_do_s2 | 2 | 0.923 | 0.898 | 0.0045 | 0.353 | 0 | 0 | PASS | 0.0080 |
| vg_e4d_dist000_A6_full_do_s3 | 3 | 0.890 | 0.840 | 0.0038 | 0.293 | 0 | 0 | PASS | 0.0092 |
| vg_e4d_dist144_A5_full_do_s2 | 2 | 0.436 | 0.495 | 0.0092 | 0.099 | 0 | 0 | PASS | 0.0195 |
| vg_e4d_dist144_A5_full_do_s3 | 3 | 0.278 | 0.280 | 0.0097 | 0.046 | 0 | 22530 | PASS | 0.0230 |
| vg_e4d_dist144_A6_full_do_s2 | 2 | 0.916 | 0.887 | 0.0049 | 0.324 | 0 | 0 | PASS | 0.0083 |
| vg_e4d_dist144_A6_full_do_s3 | 3 | 0.890 | 0.849 | 0.0053 | 0.250 | 0 | 0 | PASS | 0.0110 |
| vg_e4d_dist332_A5_full_do_s2 | 2 | 0.405 | 0.500 | 0.0119 | 0.084 | 0 | 0 | PASS | 0.0220 |
| vg_e4d_dist332_A5_full_do_s3 | 3 | 0.271 | 0.306 | 0.0114 | 0.099 | 0 | 17500 | PASS | 0.0237 |
| vg_e4d_dist332_A6_full_do_s2 | 2 | 0.935 | 0.911 | 0.0036 | 0.345 | 0 | 0 | PASS | 0.0070 |
| vg_e4d_dist332_A6_full_do_s3 | 3 | 0.883 | 0.832 | 0.0044 | 0.267 | 0 | 0 | PASS | 0.0094 |
| vg_e4d_dist548_A5_full_do_s2 | 2 | 0.353 | 0.466 | 0.0142 | 0.042 | 0 | 5848 | PASS | 0.0236 |
| vg_e4d_dist548_A5_full_do_s3 | 3 | 0.449 | 0.560 | 0.0127 | 0.050 | 0 | 12000 | PASS | 0.0248 |
| vg_e4d_dist548_A6_full_do_s2 | 2 | 0.942 | 0.928 | 0.0046 | 0.335 | 0 | 0 | PASS | 0.0072 |
| vg_e4d_dist548_A6_full_do_s3 | 3 | 0.912 | 0.878 | 0.0042 | 0.284 | 0 | 0 | PASS | 0.0096 |
| vg_e4d_dist764_A5_full_do_s2 | 2 | 0.448 | 0.578 | 0.0122 | 0.010 | 0 | 4123 | PASS | 0.0224 |
| vg_e4d_dist764_A5_full_do_s3 | 3 | 0.306 | 0.349 | 0.0111 | 0.053 | 0 | 20000 | PASS | 0.0230 |
| vg_e4d_dist764_A6_full_do_s2 | 2 | 0.956 | 0.952 | 0.0049 | 0.355 | 0 | 0 | PASS | 0.0097 |
| vg_e4d_dist764_A6_full_do_s3 | 3 | 0.906 | 0.868 | 0.0042 | 0.284 | 0 | 0 | PASS | 0.0090 |
| vg_e4d_dist980_A5_full_do_s2 | 2 | 0.503 | 0.598 | 0.0101 | 0.066 | 0 | 6000 | PASS | 0.0187 |
| vg_e4d_dist980_A5_full_do_s3 | 3 | 0.435 | 0.593 | 0.0149 | 0.041 | 0 | 4341 | PASS | 0.0268 |
| vg_e4d_dist980_A6_full_do_s2 | 2 | 0.937 | 0.915 | 0.0038 | 0.360 | 0 | 0 | PASS | 0.0079 |
| vg_e4d_dist980_A6_full_do_s3 | 3 | 0.913 | 0.890 | 0.0061 | 0.283 | 0 | 0 | PASS | 0.0121 |
| vg_e4s_share100_A5_full_do_s2 | 2 | 0.393 | 0.457 | 0.0102 | 0.053 | 0 | 8371 | PASS | 0.0197 |
| vg_e4s_share100_A5_full_do_s3 | 3 | 0.382 | 0.409 | 0.0092 | 0.068 | 0 | 12000 | PASS | 0.0218 |
| vg_e4s_share100_A6_full_do_s2 | 2 | 0.940 | 0.924 | 0.0043 | 0.319 | 0 | 0 | PASS | 0.0081 |
| vg_e4s_share10_A5_full_do_s2 | 2 | 0.253 | 0.667 | 0.0106 | -0.004 | 9 | 21860 | PASS | 0.0206 |
| vg_e4s_share10_A5_full_do_s3 | 3 | 0.135 | 0.318 | 0.0123 | 0.022 | 158 | 40241 | PASS | 0.0246 |
| vg_e4s_share10_A6_full_do_s2 | 2 | 0.679 | 0.701 | 0.0107 | 0.035 | 0 | 24500 | PASS | 0.0193 |
| vg_e4s_share28_A5_full_do_s2 | 2 | 0.150 | 0.333 | 0.0105 | 0.020 | 6 | 22000 | PASS | 0.0192 |
| vg_e4s_share28_A5_full_do_s3 | 3 | 0.176 | 0.357 | 0.0114 | -0.005 | 2758 | 37696 | PASS | 0.0246 |
| vg_e4s_share28_A6_full_do_s2 | 2 | 0.714 | 0.699 | 0.0087 | 0.038 | 0 | 324 | PASS | 0.0163 |
| vg_e4s_share46_A5_full_do_s2 | 2 | 0.311 | 0.561 | 0.0122 | 0.012 | 0 | 7500 | PASS | 0.0223 |
| vg_e4s_share46_A5_full_do_s3 | 3 | 0.114 | 0.229 | 0.0135 | -0.006 | 4357 | 37726 | PASS | 0.0261 |
| vg_e4s_share46_A6_full_do_s2 | 2 | 0.823 | 0.801 | 0.0085 | 0.044 | 0 | 2000 | PASS | 0.0154 |
| vg_e4s_share64_A5_full_do_s2 | 2 | 0.414 | 0.526 | 0.0092 | 0.067 | 0 | 18398 | PASS | 0.0185 |
| vg_e4s_share64_A5_full_do_s3 | 3 | 0.200 | 0.254 | 0.0102 | 0.020 | 0 | 50000 | PASS | 0.0221 |
| vg_e4s_share64_A6_full_do_s2 | 2 | 0.905 | 0.881 | 0.0057 | 0.185 | 0 | 0 | PASS | 0.0116 |
| vg_e4s_share82_A5_full_do_s2 | 2 | 0.386 | 0.489 | 0.0115 | 0.056 | 0 | 855 | PASS | 0.0202 |
| vg_e4s_share82_A5_full_do_s3 | 3 | 0.341 | 0.413 | 0.0106 | 0.070 | 0 | 26382 | PASS | 0.0232 |
| vg_e4s_share82_A6_full_do_s2 | 2 | 0.942 | 0.934 | 0.0054 | 0.338 | 0 | 0 | PASS | 0.0098 |
| vg_e5_A5_full_do_s2 | 2 | 0.393 | 0.457 | 0.0102 | 0.053 | 0 | 8371 | PASS | 0.0197 |
| vg_e5_A7_full_do_s2 | 2 | 0.546 | 0.713 | 0.0112 | 0.065 | 0 | 1000 | PASS | 0.0203 |

**Requirement 1 (full above eFADE), smoke:** 105 of 105 cells.

## Detection FPR of MOBIGUARD's own family per variant (limit 5 %) and benign system FPR
- cells with FPR above 5 %: 0 of 183

## Closed loop: honest vehicles quarantined (limit 5 %), containment, M4, M6
| tag | seed | honest % | attackers | prevented / quarantined / revoked / uncontained | contained % | M4 (ms) | M6 (ms) | honest <= 5 % |
|---|---|---|---|---|---|---|---|---|
| nx_n1_A1_p40_full_cl_s2 | 2 | 0.0 | 32 | 16 / 9 / 7 / 0 | 100 | 1006 | 28.9 | PASS |
| nx_n1_A3_p40_full_cl_s2 | 2 | 1.0 | 31 | 0 / 0 / 31 / 0 | 100 | 226 | 37.0 | PASS |
| nx_n1_A5_p40_full_cl_s2 | 2 | 1.5 | 32 | 26 / 4 / 2 / 0 | 100 | 384 | 47.1 | PASS |
| nx_n1_A7_p40_full_cl_s2 | 2 | 0.0 | 32 | 28 / 3 / 1 / 0 | 100 | 682 | 32.6 | PASS |
| nx_n3_nocrypto_A1_p40_nocrypto_cl_s2 | 2 | 0.0 | 32 | 19 / 8 / 5 / 0 | 100 | 1334 | 13.5 | PASS |
| nx_n3_nolstm_A5_p40_nolstm_cl_s2 | 2 | 1.5 | 32 | 26 / 4 / 2 / 0 | 100 | 384 | 47.1 | PASS |
| nx_n3_nozerotrust_A1_p40_nozerotrust_cl_s2 | 2 | 0.5 | 29 | 2 / 17 / 0 / 10 | 66 | 38421 | 79.1 | PASS |
| ph_ab10_A1_p40_cl_s2 | 2 | 1.0 | 32 | 21 / 1 / 10 / 0 | 100 | 4511 | 49.9 | PASS |
| ph_ab10_A2_p40_cl_s2 | 2 | 0.5 | 99 | 69 / 24 / 0 / 6 | 94 | 25456 | 39.5 | PASS |
| ph_ab11rot0_A1_p40_cl_s2 | 2 | 1.0 | 32 | 20 / 7 / 5 / 0 | 100 | 2601 | 35.2 | PASS |
| ph_ab11rot1_A1_p40_cl_s2 | 2 | 0.5 | 32 | 20 / 7 / 5 / 0 | 100 | 2601 | 90.5 | PASS |
| ph_ab12_A1_p40_cl_s2 | 2 | 0.0 | 25 | 2 / 20 / 0 / 3 | 88 | 13535 | 65.0 | PASS |
| ph_ab12_A3_p40_cl_s2 | 2 | 0.0 | 31 | 0 / 31 / 0 / 0 | 100 | 12335 | 35.4 | PASS |
| ph_ab1_A1_p40_cl_s2 | 2 | 0.5 | 32 | 20 / 4 / 8 / 0 | 100 | 2704 | 80.0 | PASS |
| ph_ab4_A2_p40_cl_s2 | 2 | 1.0 | 105 | 74 / 28 / 0 / 3 | 97 | 28709 | 17.5 | PASS |
| ph_ab7_A1_p40_cl_s2 | 2 | 0.0 | 32 | 17 / 0 / 15 / 0 | 100 | 3317 | 145.5 | PASS |
| ph_ab7_A2_p40_cl_s2 | 2 | 0.0 | 17 | 0 / 0 / 0 / 17 | 0 | n/a | 97.9 | PASS |
| ph_ab7_A3_p40_cl_s2 | 2 | 0.0 | 32 | 0 / 0 / 32 / 0 | 100 | 250 | 44.1 | PASS |
| ph_ab7_A4_p40_cl_s2 | 2 | 0.0 | 80 | 0 / 0 / 0 / 80 | 0 | n/a | 133.7 | PASS |
| ph_ab8_A1_p40_cl_s2 | 2 | 0.0 | 25 | 2 / 20 / 0 / 3 | 88 | 13535 | 65.0 | PASS |
| ph_ab8_A3_p40_cl_s2 | 2 | 0.0 | 31 | 0 / 31 / 0 / 0 | 100 | 12335 | 35.4 | PASS |
| ph_ab9_A1_p40_cl_s2 | 2 | 0.0 | 25 | 2 / 20 / 0 / 3 | 88 | 13535 | 65.0 | PASS |
| ph_ab9_A3_p40_cl_s2 | 2 | 0.0 | 31 | 0 / 31 / 0 / 0 | 100 | 12335 | 35.4 | PASS |
| ph_e1_A1_K4_d100_full_cl_s2 | 2 | 1.0 | 64 | 18 / 17 / 10 / 19 | 70 | 2111 | 80.0 | PASS |
| ph_e1_A1_K4_d100_full_cl_s3 | 3 | 0.5 | 64 | 17 / 20 / 4 / 23 | 64 | 1300 | 50.3 | PASS |
| ph_e1_A1_p40_d100_full_cl_s2 | 2 | 0.5 | 32 | 20 / 7 / 5 / 0 | 100 | 2601 | 90.5 | PASS |
| ph_e1_A1_p40_d100_full_cl_s3 | 3 | 1.5 | 32 | 23 / 6 / 3 / 0 | 100 | 1541 | 65.6 | PASS |
| ph_e1_A2_p40_d100_full_cl_s2 | 2 | 0.0 | 103 | 74 / 25 / 0 / 4 | 96 | 26992 | 88.8 | PASS |
| ph_e1_A2_p40_d100_full_cl_s3 | 3 | 0.0 | 95 | 66 / 24 / 0 / 5 | 95 | 25541 | 35.7 | PASS |
| ph_e1_A3_K4_full_cl_s2 | 2 | 0.0 | 61 | 0 / 0 / 61 / 0 | 100 | 200 | 58.1 | PASS |
| ph_e1_A3_p40_full_cl_s2 | 2 | 0.5 | 31 | 0 / 0 / 31 / 0 | 100 | 250 | 44.1 | PASS |
| ph_e1_A3_p40_full_cl_s3 | 3 | 0.0 | 31 | 0 / 0 / 31 / 0 | 100 | 250 | 75.7 | PASS |
| ph_e1_A4_p40_full_cl_s2 | 2 | 1.0 | 80 | 0 / 78 / 0 / 2 | 98 | 33921 | 14.5 | PASS |
| ph_e1_A4_p40_full_cl_s3 | 3 | 0.0 | 80 | 0 / 80 / 0 / 0 | 100 | 32398 | 61.4 | PASS |
| ph_e2_v150_A1_full_cl_s2 | 2 | 0.5 | 32 | 12 / 8 / 12 / 0 | 100 | 2117 | 149.2 | PASS |
| ph_e3_N280_A1_full_cl_s2 | 2 | 0.4 | 32 | 28 / 2 / 2 / 0 | 100 | 3009 | 225.5 | PASS |
| ph_e3_N280_A1_full_cl_s3 | 3 | 0.7 | 32 | 29 / 2 / 1 / 0 | 100 | 1889 | 164.3 | PASS |
| ph_e5_A1_full_cl_s2 | 2 | 0.5 | 32 | 20 / 7 / 5 / 0 | 100 | 2601 | 90.5 | PASS |
| ph_e5_A3_full_cl_s2 | 2 | 0.5 | 31 | 0 / 0 / 31 / 0 | 100 | 250 | 44.1 | PASS |
| vg_ab10_A5_p40_cl_s2 | 2 | 1.5 | 32 | 29 / 1 / 2 / 0 | 100 | 1384 | 143.1 | PASS |
| vg_ab11rot0_A5_p40_cl_s2 | 2 | 1.5 | 32 | 29 / 1 / 2 / 0 | 100 | 1384 | 143.1 | PASS |
| vg_ab11rot1_A5_p40_cl_s2 | 2 | 1.5 | 32 | 29 / 1 / 2 / 0 | 100 | 1384 | 143.1 | PASS |
| vg_ab12_A5_p40_cl_s2 | 2 | 0.0 | 18 | 5 / 10 / 0 / 3 | 83 | 3662 | 216.8 | PASS |
| vg_ab1_A5_p40_cl_s2 | 2 | 0.0 | 32 | 29 / 1 / 2 / 0 | 100 | 894 | 63.5 | PASS |
| vg_ab1_A7_p40_cl_s2 | 2 | 0.0 | 32 | 30 / 2 / 0 / 0 | 100 | 495 | 65.0 | PASS |
| vg_ab7_A5_p40_cl_s2 | 2 | 0.0 | 32 | 27 / 0 / 5 / 0 | 100 | 2329 | 32.5 | PASS |
| vg_ab7_A6_p40_cl_s2 | 2 | 0.0 | 39 | 0 / 0 / 0 / 39 | 0 | n/a | 18.6 | PASS |
| vg_ab7_A8_p40_cl_s2 | 2 | 0.0 | 37 | 0 / 0 / 0 / 37 | 0 | n/a | 54.5 | PASS |
| vg_ab8_A5_p40_cl_s2 | 2 | 0.0 | 18 | 5 / 10 / 0 / 3 | 83 | 3662 | 216.8 | PASS |
| vg_ab9_A5_p40_cl_s2 | 2 | 0.0 | 18 | 5 / 10 / 0 / 3 | 83 | 3662 | 216.8 | PASS |
| vg_e1_A5_K4_full_cl_s2 | 2 | 0.0 | 64 | 51 / 1 / 5 / 7 | 89 | 1298 | 54.7 | PASS |
| vg_e1_A5_p40_i100_full_cl_s2 | 2 | 1.5 | 32 | 29 / 1 / 2 / 0 | 100 | 1384 | 143.1 | PASS |
| vg_e1_A6_p40_i100_full_cl_s2 | 2 | 0.0 | 40 | 3 / 37 / 0 / 0 | 100 | 567 | 37.4 | PASS |
| vg_e1_A7_K4_full_cl_s2 | 2 | 0.5 | 64 | 51 / 2 / 7 / 4 | 94 | 1572 | 68.9 | PASS |
| vg_e1_A7_p40_i100_full_cl_s2 | 2 | 0.0 | 32 | 29 / 1 / 2 / 0 | 100 | 2911 | 13.5 | PASS |
| vg_e1_A8_p40_i100_full_cl_s2 | 2 | 1.0 | 38 | 4 / 33 / 0 / 1 | 97 | 7098 | 121.1 | PASS |
| vg_e2_v150_A5_full_cl_s2 | 2 | 0.5 | 32 | 25 / 5 / 2 / 0 | 100 | 953 | 91.1 | PASS |
| vg_e3_N280_A5_full_cl_s2 | 2 | 1.4 | 32 | 30 / 0 / 2 / 0 | 100 | 2107 | 26.9 | PASS |
| vg_e5_A5_full_cl_s2 | 2 | 1.5 | 32 | 29 / 1 / 2 / 0 | 100 | 1384 | 143.1 | PASS |
| vg_e5_A7_full_cl_s2 | 2 | 0.0 | 32 | 29 / 1 / 2 / 0 | 100 | 2911 | 13.5 | PASS |

## Ablations: ablated arm against the full arm, judged on the arm's own metric (requirement 2: no ablated arm above full)
| ablation | cell | seed | metric | full | ablated | expected effect | result |
|---|---|---|---|---|---|---|---|
| AB10 | A1 p40 cl | 2 | forged proofs accepted % (of invalid) | 0.0 (112893) | 4.2 (110702) | ablated accepts forgeries | PASS |
| AB10 | A2 p40 cl | 2 | forged proofs accepted % (of invalid) | 0.0 (103506) | 43.9 (107592) | ablated accepts forgeries | PASS |
| AB12 | A1 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB12 | A3 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB1 | A1 p40 do | 2 | M1 | 0.926 | 0.842 | ablated below full | PASS |
| AB1 | A2 p40 do | 2 | M1 | 0.934 | 0.642 | ablated below full | PASS |
| AB4 | A2 p40 cl | 2 | M7 B / M10 timestamps exposed | 205466 / 0 | 103066 / 11552 | fewer proof bytes, exposed values | PASS |
| AB7 | A2 p40 cl | 2 | uncontained attackers / contained % | 4 / 96 | 17 / 0 | ablated leaves more uncontained | PASS |
| AB7 | A4 p40 cl | 2 | uncontained attackers / contained % | 2 / 98 | 80 / 0 | ablated leaves more uncontained | PASS |
| AB8 | A1 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB8 | A3 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB9 | A1 p40 cl | 2 | failover events / M5 ms | 2 / 12 | 0 / 0 | ablated no failover | PASS |
| AB9 | A3 p40 cl | 2 | failover events / M5 ms | 2 / 12 | 0 / 0 | ablated no failover | PASS |
| AB10 | A5 p40 cl | 2 | forged proofs accepted % (of invalid) | 0.0 (117992) | 3.8 (117984) | ablated accepts forgeries | PASS |
| AB12 | A5 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB6 | A7 p40 do | 2 | M1 | 0.546 | 0.284 | ablated below full | PASS |
| AB6 | A8 p40 do | 2 | M1 | 0.966 | 0.795 | ablated below full | PASS |
| AB7 | A6 p40 cl | 2 | uncontained attackers / contained % | 0 / 100 | 39 / 0 | ablated leaves more uncontained | PASS |
| AB7 | A8 p40 cl | 2 | uncontained attackers / contained % | 1 / 97 | 37 / 0 | ablated leaves more uncontained | PASS |
| AB8 | A5 p40 cl | 2 | M11 UFCR % | 100.0 | 0.0 | ablated lower | PASS |
| AB9 | A5 p40 cl | 2 | failover events / M5 ms | 2 / 12 | 0 / 0 | ablated no failover | PASS |
| AB11 | A1 p40 cl | 2 | revoked-key reuse accepted / attempted | 0.000 (rotation on) | 1.000 (rotation off) | rotation off accepts more | PASS |
| AB11 | A5 p40 cl | 2 | revoked-key reuse accepted / attempted | 0.000 (rotation on) | 1.000 (rotation off) | rotation off accepts more | PASS |

### NEXUS N3 layers, each judged by what it protects
| layer | cell | seed | metric | full | ablated | result |
|---|---|---|---|---|---|---|
| No-Crypto | A1 | 2 | M7 B / M10 exposed | 205466 / 0 | 64 / 200178 | PASS |
| No-LSTM | A4 | 2 | M1 | 0.665 | 0.659 | PASS |
| No-LSTM | A6 | 2 | M1 | 0.872 | 0.432 | PASS |
| No-ZeroTrust | A1 | 2 | UFCR % / honest % / contained % | 100.0 / 0.0 / 100 | 0.0 / 0.5 / 66 | PASS |

## Sweeps: direction along the axis (requirements 3 and 4; end points and middle only)
| sweep | variant | seed | points (x: M1) | monotone / dip |
|---|---|---|---|---|
| nx n2 | S1 | 2 | 100: 0.869, 160: 0.904, 220: 0.913, 280: 0.880 | non-monotone |
| nx n2 | S5 | 2 | 100: 0.585, 280: 0.491 | falls |
| ph e2 | S1 | 2 | v10: 0.931, v40: 0.914, v70: 0.872, v100: 0.830, v130: 0.828, v150: 0.842 | dip within seed spread |
| ph e2 | S1 | 3 | v10: 0.918, v40: 0.914, v70: 0.869, v100: 0.840, v130: 0.839, v150: 0.856 | dip within seed spread |
| ph e2 | S2 | 2 | v10: 0.604, v40: 0.715, v70: 0.695, v100: 0.698, v130: 0.705, v150: 0.721 | dip within seed spread |
| ph e2 | S2 | 3 | v10: 0.503, v40: 0.699, v70: 0.673, v100: 0.706, v130: 0.737, v150: 0.716 | per-point dip (see requirement check below) |
| ph e2 | S3 | 2 | v10: 1.000, v150: 1.000 | flat (<0.005) |
| ph e2 | S3 | 3 | v10: 1.000, v150: 1.000 | flat (<0.005) |
| ph e3 | S1 | 2 | N100: 0.914, N280: 0.852 | falls |
| ph e3 | S1 | 3 | N100: 0.896, N280: 0.894 | flat (<0.005) |
| ph e3 | S3 | 2 | N100: 1.000, N280: 0.972 | falls |
| ph e3 | S3 | 3 | N100: 1.000, N280: 0.973 | falls |
| ph e4 | S1 | 2 | r0p1: 0.893, r1p0: 0.927 | rises |
| vg e2 | S5 | 2 | v10: 0.741, v40: 0.485, v70: 0.522, v130: 0.533, v150: 0.467 | dip within seed spread |
| vg e2 | S5 | 3 | v10: 0.694, v40: 0.538, v70: 0.532, v100: 0.497, v130: 0.545, v150: 0.472 | per-point dip (see requirement check below) |
| vg e2 | S6 | 2 | v10: 0.970, v40: 0.917, v70: 0.862, v100: 0.777, v130: 0.707, v150: 0.689 | monotone |
| vg e2 | S7 | 2 | v10: 0.731, v40: 0.737, v70: 0.821, v100: 0.786, v130: 0.806, v150: 0.775 | per-point dip (see requirement check below) |
| vg e2 | S7 | 3 | v10: 0.768, v40: 0.791, v70: 0.812, v100: 0.774, v130: 0.769, v150: 0.795 | dip within seed spread |
| vg e2 | S8 | 2 | v10: 0.979, v40: 0.968, v70: 0.954, v100: 0.941, v130: 0.928, v150: 0.938 | per-point dip (see requirement check below) |
| vg e2 | S8 | 3 | v10: 0.976, v40: 0.969, v70: 0.952, v100: 0.935, v130: 0.925, v150: 0.930 | per-point dip (see requirement check below) |
| vg e3 | S5 | 2 | N100: 0.486, N280: 0.362 | falls |
| vg e3 | S6 | 2 | N100: 0.906, N160: 0.921, N220: 0.949, N280: 0.949 | non-monotone |
| vg e4d | S5 | 2 | dist000: 0.356, dist144: 0.436, dist332: 0.405, dist548: 0.353, dist764: 0.448, dist980: 0.503 | dip within seed spread |
| vg e4d | S5 | 3 | dist000: 0.248, dist144: 0.278, dist332: 0.271, dist548: 0.449, dist764: 0.306, dist980: 0.435 | dip within seed spread |
| vg e4d | S6 | 2 | dist000: 0.923, dist144: 0.916, dist332: 0.935, dist548: 0.942, dist764: 0.956, dist980: 0.937 | dip within seed spread |
| vg e4d | S6 | 3 | dist000: 0.890, dist144: 0.890, dist332: 0.883, dist548: 0.912, dist764: 0.906, dist980: 0.913 | dip within seed spread |
| vg e4s | S5 | 2 | share10: 0.253, share28: 0.150, share46: 0.311, share64: 0.414, share82: 0.386, share100: 0.393 | per-point dip (see requirement check below) |
| vg e4s | S5 | 3 | share10: 0.135, share28: 0.176, share46: 0.114, share64: 0.200, share82: 0.341, share100: 0.382 | dip within seed spread |
| vg e4s | S6 | 2 | share10: 0.679, share28: 0.714, share46: 0.823, share64: 0.905, share82: 0.942, share100: 0.940 | non-monotone |

## Hydra: breach rate per configuration (control plane over K, data plane over p = 30 %); requirement: 'both' at or above 'compromise only'; below it = the speed effect (supervisor 2026-10-21: without a window the two configs differ only in speed)
| variant | point | seed | neither | mobility only | compromise only | both | both >= compromise |
|---|---|---|---|---|---|---|---|
| A1 | K1 | 2 | 0.0230 | 0.0026 | 0.0315 | 0.0431 | PASS |
| A1 | K1 | 3 | 0.0239 | 0.0023 | 0.0332 | 0.0439 | PASS |
| A1 | K4 | 2 | 0.1694 | 0.0124 | 0.2362 | 0.2272 | speed effect (report as such) |
| A1 | K4 | 3 | 0.1666 | 0.0112 | 0.2374 | 0.2269 | speed effect (report as such) |
| A3 | K4 | 2 | 0.0709 | 0.0007 | 0.1134 | 0.1204 | PASS |
| A3 | K4 | 3 | 0.0687 | 0.0001 | 0.1145 | 0.1264 | PASS |
| A2 | p30 | 2 | 0.0033 | 0.0343 | 0.1189 | 0.1396 | PASS |
| A2 | p30 | 3 | 0.0061 | 0.0379 | 0.1681 | 0.1355 | speed effect (report as such) |
| A6 | p30 | 2 | 0.0765 | 0.3715 | 1.0000 | 0.8594 | speed effect (report as such) |
| A6 | p30 | 3 | 0.0772 | 0.3682 | 1.0000 | 0.8520 | speed effect (report as such) |


## AB13 (adopted design): vehicle delay attack, paired adaptive vs static S1, per-arm LSTM corroboration
| AB13p | cell | seed | family M1 adaptive / static | S1 alone adaptive / static | check | result |
|---|---|---|---|---|---|---|
| AB13p | A2 60 km/h 244 ms | 2 | 0.605 / 0.486 | 0.195 / 0.090 | static not above adaptive | PASS |
| AB13p | A2 60 km/h 244 ms | 3 | 0.700 / 0.629 | 0.190 / 0.053 | static not above adaptive | PASS |
| AB13p | A2 10 km/h 244 ms | 2 | 0.838 / 0.488 | 0.439 / 0.083 | static not above adaptive | PASS |
| AB13p | A2 10 km/h 244 ms | 3 | 0.874 / 0.573 | 0.494 / 0.053 | static not above adaptive | PASS |

## Sweeps judged by the 4 requirements (two-seed mean where seed 3 ran; trend beyond the sweep seed spread; MOBIGUARD above baseline at every point)
| sweep | attack | points (MOBIGUARD / baseline) | trend | result |
|---|---|---|---|---|
| PHANTOM Exp 2 | A1 | 10: 0.925/0.736, 40: 0.914/0.733, 70: 0.871/0.777, 100: 0.835/0.743, 130: 0.833/0.750, 150: 0.849/0.756 | falls -0.075 (spread 0.009) | PASS |
| PHANTOM Exp 2 equalised | A2 | 10: 0.707/0.523, 100: 0.645/0.629, 150: 0.684/0.664 | falls -0.023 (spread 0.022) | PASS |
| PHANTOM Exp 3 | A1 | 100: 0.905/0.854, 280: 0.873/0.788 | falls -0.032 (spread 0.030) | PASS |
| PHANTOM Exp 3 | A3 | 100: 1.000/0.993, 280: 0.972/0.969 | falls -0.028 (spread 0.001) | PASS |
| VANGUARD Exp 2 | A5 | 10: 0.718/0.148, 40: 0.512/0.125, 70: 0.527/0.105, 100: 0.497/0.160, 130: 0.539/0.166, 150: 0.469/0.138 | falls -0.248 (spread 0.025) | PASS |
| VANGUARD Exp 2 | A6 | 10: 0.970/0.283, 40: 0.917/0.233, 70: 0.862/0.197, 100: 0.777/0.190, 130: 0.707/0.154, 150: 0.689/0.149 | falls -0.281 (spread 0.000) | PASS |
| VANGUARD Exp 2 | A7 | 10: 0.749/0.126, 40: 0.764/0.159, 70: 0.816/0.106, 100: 0.780/0.146, 130: 0.788/0.145, 150: 0.785/0.130 | rises +0.036 (spread 0.028) | PASS |
| VANGUARD Exp 2 | A8 | 10: 0.978/0.196, 40: 0.968/0.213, 70: 0.953/0.151, 100: 0.938/0.143, 130: 0.927/0.073, 150: 0.934/0.135 | falls -0.044 (spread 0.004) | PASS |
| VANGUARD Exp 4 share | A5 | 10: 0.194/0.009, 28: 0.163/0.008, 46: 0.213/0.003, 64: 0.307/0.043, 82: 0.363/0.063, 100: 0.388/0.060 | rises +0.194 (spread 0.102) | PASS |
| VANGUARD Exp 4 share | A6 | 10: 0.679/0.035, 28: 0.714/0.038, 46: 0.823/0.044, 64: 0.905/0.185, 82: 0.942/0.338, 100: 0.940/0.319 | rises +0.261 (spread 0.000) | PASS |
| VANGUARD Exp 4 distance | A5 | 980: 0.469/0.054, 764: 0.377/0.032, 548: 0.401/0.046, 332: 0.338/0.091, 144: 0.357/0.072, 0: 0.302/0.031 | falls -0.167 (spread 0.117) | PASS |
| VANGUARD Exp 4 distance | A6 | 980: 0.925/0.322, 764: 0.931/0.320, 548: 0.927/0.309, 332: 0.909/0.306, 144: 0.903/0.287, 0: 0.907/0.323 | falls -0.018 (spread 0.035) | PASS (vehicle line, flat by design: decision 80) |
