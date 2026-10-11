# Offline ablations AB2, AB3, AB5 on the final detector (classification head), 2026-10-11

Written for: the supervisor. Replaces the earlier reconstruction-path scripts (`ab2_centralized_baseline.py`, `ab3_feature_ablation.py`, `poison_sweep.py`), which scored a rule that is no longer the deployed one.
Code `lstm_pipeline/src/ab_offline_head.py`, grid `scripts/run_ab_offline.sh`, table `scripts/ab_offline_report.py` -> `docs/ab_offline_results.txt`, per-run JSON in `lstm_pipeline/ab_offline/`.

Method. Every arm uses the same simplified, fixed-hyperparameter federated scheme (R = 30 rounds, lr 1e-3, batch 64, 3 local epochs; no arm gets a larger tuning budget), then the final
head procedure: frozen encoder, `fc_cls` trained with weighted BCE on the seed 6-8 windows (event labels), per-RSU threshold = max(0.05, 99th percentile of the RSU's benign validation
P(attack)) on validation seeds 2 and 3, MCC pooled over A1, A2, A5-A8 + benign. Three training seeds per cell, mean +- sd; seed 1 never decides. The absolute level (about 0.37) is below
the tuned final model (0.429) because of the simplified scheme; only differences between arms are meaningful, and only beyond the spread of about +-0.01.

| Ablation | Arm | Pooled val MCC | Notes |
|---|---|---|---|
| AB2 federated vs centralised (M1, M10) | federated, BRFA-v2 | 0.374 +- 0.010 (test 0.374 +- 0.011) | 0 raw rows leave the RSUs |
| | centralised | 0.360 +- 0.012 (test 0.370 +- 0.021) | 4,800 raw benign training windows leave the RSUs; no detection gain |
| AB3 zeroed proof column (M1 per variant) | full, 11 features | 0.374 +- 0.010 | |
| | pi_delay zeroed (feature 3) | 0.377 +- 0.014 | A1 0.36 vs 0.37, A2 0.51 vs 0.51: no measurable loss |
| | pi_hop zeroed (feature 4) | 0.371 +- 0.007 | A5 0.12 vs 0.14, A7 0.13 vs 0.16: at most -0.03, within about two spreads |
| AB5 poisoned fraction rho (M1, M8 = MCC(0) - MCC(rho)), 50x-scaled submissions | BRFA-v2 rho = 0 / 0.05 / 0.10 / 0.15 / 0.20 / 0.25 | 0.374 / 0.370 / 0.373 / 0.346 / 0.351 / 0.329 | M8 = 0.004 / 0.001 / 0.028 / 0.023 / 0.045 |
| | FedAvg rho = 0 / 0.05 / 0.10 / 0.15 / 0.20 / 0.25 | 0.382 / -0.027 +- 0.106 / 0.000 / 0.000 / 0.000 / 0.000 | diverges (non-finite weights, no usable detector, scored MCC 0) in 3 of 3 seeds at every rho >= 0.10 |

Reading. (1) Federated training costs no detection quality against centralised (0.374 vs 0.360, inside the spread) and keeps raw rows on the RSUs: the privacy cost is the whole difference.
(2) Neither proof column adds a measurable gain as an LSTM input at this budget; their value is in the rule engine (the proofs still gate the rules in the ablated arm). (3) BRFA-v2 holds
within 0.005 of clean up to rho = 0.10 and degrades gently beyond (0.045 at rho = 0.25, which is the PBFT bound); naive FedAvg is destroyed by a 5 % poisoned fraction.
Disclosure: poisoning is 50x scaling of the submitted weights (the planned sign flip was replaced earlier); rho = 0 spread across training seeds is +-0.010, which is the noise floor for M8.
