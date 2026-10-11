# Audit page: Hydra (paper says / code does / same or different)

Written for: the supervisor. Tag af57ce3, Manhattan (real OSM extract), 181 s, seed 1, no defence, 164 runs; table `hydra_breach.csv` (this folder).

| # | Item | Letter says | Code does | Verdict | Note |
|---|---|---|---|---|---|
| 1 | Taxonomy (eq:exhaustive, 2 x 2 x 2 = 8) | promise x plane x mechanism | A1-A8 are S1-S8: control plane A1, A3, A5, A7, data plane A2, A4, A6, A8; deadline A1-A4, destination A5-A8 | SAME | |
| 2 | Deadline and destination indicators (eq:chi-tau, eq:chi-dest) | chi_tau = 1 when delivery misses tau; chi_D = 1 when a copy lands outside D(p) | measured as TVR (late safety-critical hop observations / observations) and copies sent / distinct packets observed (capped at 1); the eavesdrop counter is not used because it counts ambient overhearing | SAME in meaning, definition stated | |
| 3 | Dwell window (eq:handoff-rate, eq:dwell, Algorithm "Data Plane Procedure") | a data-plane actor acts once per window omega = 2R/s, opportunities recur at lambda = s/L | `--hydra_dwell`: at most one action per zone residence L/s (L = 250 m = 2R) for A2, A6, A8; the speed is the trace's configured speed on every node | SAME for A2, A6, A8 | |
| 4 | Stream variant S4 | inject a low-rate stream inside the window then stop | not window-limited: with L = 2R the window is the whole residence, so the restriction would be vacuous | DIFFERENT, stated | A4 breach is identical across the compromise switch |
| 5 | Compromise removes the window | a compromised controller holds the state and races no window | `--hydra_compromise=1` removes the limit for A2, A6, A8; control-plane variants are performed by the compromised controller by definition, so the switch does nothing to them | SAME | A2 attack actions at p40: 196 -> 1,529 (mobility) -> 7,722 (compromise) |
| 6 | Analytical terms (Psi, Phi_tau, Omega, Phi_D, Sigma) | closed forms | not simulated; the experiment measures breach rates only | SAME (analysis only) | |
| 7 | Four configurations | neither, mobility only, compromise only, both; low speed where mobility is off, high where on | speeds 10 and 140 km/h Manhattan traces (time-scaled; mean moving 10.8 and 135.5 km/h; p95 18 and 211, max 37 and 513 km/h) | SAME, trace extremes disclosed | |
| 8 | Prediction: both dominates throughout | stated in the text | neither < mobility < compromise at every p; both is 0.01-0.02 BELOW compromise only | NOT reproduced | data-plane variants saturate at 1.0; control-plane variants show lower breach on the fast trace (traffic differs); report as found |
| 9 | "No defence" | letter has no defence | `nodef` arm: LRAD OBU/RSU off, quarantine off, detection-only | SAME | |
| 10 | Wording | "simulated separately and pooled" | eight single-variant runs per configuration and p, macro mean | SAME | |

Pooled macro breach rate, p = 20 / 40 / 60 / 80 / 100: neither 0.041 / 0.124 / 0.185 / 0.258 / 0.313; mobility 0.071 / 0.224 / 0.351 / 0.397 / 0.444; compromise 0.122 / 0.383 / 0.448 / 0.534 / 0.601; both 0.109 / 0.372 / 0.434 / 0.514 / 0.586.
