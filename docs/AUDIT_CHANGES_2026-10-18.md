# MOBIGUARD audit changes (branch `audit-fixes-2026-10`, 2026-10-18)

Supervisor audit of the four papers (PHANTOM, VANGUARD-HF, NEXUS, Hydra) against the four result requirements: beat the baselines, ablations show the expected effect on the right metric, results not flat over x, and no implausible or inverted results.

- **Branch:** `audit-fixes-2026-10`, on top of `a3f7a19`. `n12` is untouched. List them with `git log --oneline a3f7a19..audit-fixes-2026-10`.
- **Defaults:** every fix below is ON by default. The listed flag set to 0 reproduces the earlier behaviour, for comparison only.
- **Status:** **tested** = verified in simulation on seeds 2,3 at 181 s. **smoke** = short debug run or offline replay only. **open** = decided, not done yet.
- **Seed 1:** nothing runs on seed 1 until the supervisor confirms.

## 1. Bugs fixed

| What was wrong | Fix | Status |
|---|---|---|
| TAP-riding runs never ran S3/S4: `ComputeTcamDetection` sits inside the security-metrics writer, which returned early whenever TAP was on | Writer no longer returns early when all detectors run | tested |
| The S3/S4 gate on the LSTM (`lrad.h`) tested `rsu < 300`, so it never covered RSU ids ≥ 300 (none at N=340, 44 of 64 at N=280) | `rsu < total_size` | tested |
| Revocation never removed the revoked controller's rules: A1's poisoned delay, A3's injected TCAM rules and A5/A7's HF rules kept acting after "containment" (M4 revocation = 5000 ms was bookkeeping) | Reassignment flushes those rules (`--audit_revoke_flush`) | tested |
| Attackers whose first action came after their containment silently dropped out of M4 | Counted as uncontained (same flag) | tested |
| Two compromised controllers revoked in the same cycle: RSUs handed from the first to the second stayed on a revoked, compromised controller and were re-poisoned all run | Re-attach to the nearest still-trusted controller (same flag). Controller-flooding pushes after the warm-up: 42,880 → 0 | tested |
| Hydra: A4's attacker tick never used the dwell window (A4 inert on both axes); A5/A7 attacker RSUs ignored the compromised controllers (K inert) | A4 uses the window; A5/A7 attackers = on-path RSUs of the K compromised controllers (under `--hydra_dwell` with K set) | tested |
| `preprocessor.py` grouped windows by (rsu, attack, pct, seed), so runs sharing those keys (same attack and seed at another N, or with Byzantine clocks) were concatenated | Grouped per run file; meta gains columns 5 = N vehicles, 6 = Byzantine clocks | tested |
| `rerun_lib.py` run-tag cleanup `*_{tag}.*` also deleted other runs whose tag ends with the new tag (e.g. `v2_benign_s2` deleted `cal_v2_benign_s2`) | Exact tag match only | tested |
| `train_cls_event.py` crashed on an empty test split; the head-vs-bar choice pooled only A1/A2/A5–A8 and read a stale bar threshold | Fixed; bar recalibrated (p99.9 = 945.157) | tested |
| Revocation latency was floored at 1 s (controller trust evaluated once per second) | Each blocked poisoned FlowMod penalises its signer when it happens (`--audit_ctrl_evidence_event`) | smoke: both controllers revoked 0.25 s after attack start |

## 2. Oracles removed (simulator knowledge a real system does not have)

| Before | Now | Flag | Status |
|---|---|---|---|
| Detectors ran only when the matching attack was present: TCAM only in A3/A4, `hf_variant_guard`, witness only with HF, controller trust only in CP runs, HF evidence counters only in HF runs | Every detector runs in every run | `--audit_all_detectors` | tested |
| S3's f_unauth was decided by the attacker's flow-ID range (fid ≥ 1e6), and the `g_tcam_installed` conjunct is a legit-only registry | An honest RSU endorses a FlowMod only if it answers a PACKET_IN some RSU raised. A3's pushes are unsolicited, so S3 still fires. A4's spoofed packets do raise PACKET_INs, so S3 is correctly silent on A4, which now rests on S4 and the LSTM | `--audit_s3_observable` | tested |
| Controller penalty keyed on `controller_compromised[c]` | Penalty goes to the signer of each blocked FlowMod, a reward otherwise; each blocked FlowMod the controllers actually pushed costs 0.10/\|R_c\| | `--audit_ctrl_observable`, `--audit_ctrl_evidence_weighted` | tested |

## 3. Detection and model changes

| Change | Flag / file | Status |
|---|---|---|
| Witness overhears promiscuously on every WiFi device (data uses several 802.11p channels) | `--audit_promisc_witness` | tested |
| S4 baseline follows occupancy and S4 stays silent during the 45 s warm-up | `--s4_warmup_free` | tested |
| S1 alarm after 2 distinct delayed packets about the same sender | `--s1_confirm_temporal` | tested |
| M4 = NaN when nothing was contained | `--m4_undefined_when_none` | tested |
| LSTM silenced for 10 s after the RSU's own S3/S4 fired | `--audit_lstm_gate_hold=10` | tested (small effect). Removing the silence costs controller flooding about 0.01, so it stays |
| LSTM = classification head (per-RSU benign quantile thresholds). Retrained on data collected WITH all detectors on, N = 100–340 plus Byzantine clocks, variant-balanced loss. Val pooled MCC 0.602; A4 0.77 → 0.83, controller copying 0.22 → 0.30 | `lstm_weights_cpp.bin`, `cls_theta.json`, `models/global.pt`; `MOBIGUARD_VARIANT_BALANCE=1` (default) | tested |
| Baselines re-matched to MOBIGUARD's per-family benign rate in this configuration: TAP_MARGIN 8.186 ms (delay family 0.178 %/RSU-cycle), SFTO_THETA 0.5368 (flow-table family 1.189 %) | code defaults in `routing.cc`, `sfto_detection.h` | tested |
| Same-family corroboration: an LSTM alarm also raised by S1/S2 (delay) or S3/S4 (flow table) against the same node within the window is logged again as `LSTM_D` / `LSTM_T` | `event_log.h`, `routing.cc` (logging only) | smoke (offline replay) |
| Packet-level time to detection: first attack action to first alarm, in ms (TTDA/TTDL rows) | `event_scorer.time_to_detection_ms` | tested |

## 4. Scoring and experiment design (supervisor decisions)

- **Scoring:** `event_scorer` scores each paper's own detector family by default.
  - Delay (A1, A2): S1, S2 and `LSTM_D`, against TAP.
  - Flow table (A3, A4): S3, S4 and `LSTM_T`, against SFTO-Guard.
  - Hidden forwarding (A5–A8): S5–S8, R_anom and the LSTM, plus witness for A7/A8 only, against eFADE.
  - Benign runs: every detector. `AUDIT_SCORING=system` gives the old system-level score. Always report the system-wide benign FPR as well.
- **AB1 (OBU stage off):** detection runs use `--rsu_eval_us=0` in both arms, because the per-packet RSU evaluation delay changed the attack itself. Score AB1 on A1/A2, where the OBU stage matters. The closed-loop twins keep the delay for M6.
- **AB3 (Byzantine clock):** redesigned. Without the time proof, the forwarder's raw (lying-clock) timestamp is used (`--audit_ab3_raw_time`, run with `--time_ref_f_bad=10`). Zeroing the pi_delay column showed no effect (0.421 vs 0.423), because the delay input is already anchored. Status: smoke.
- **NEXUS No-LSTM:** the LSTM is switched off. The per-feature p99 substitute was a zero-tolerance crypto-counter rule fitted on the test seeds, and it beat Full.
- **Hydra:**
  - Attacks start at 46 s, after the warm-up. Starting at 10 s, the high-speed window ended before scoring began, so "mobility" read 0.
  - Control-plane variants are swept over K = 1–4 compromised controllers, with the same K in all four configs.
  - Data-plane variants are swept over p = 5, 10, 20, 30 %.
  - Report "both" below "compromise" as the speed effect: with no window, those two configs differ only in speed.
- **A3/A4 vs SFTO-Guard:**
  - Keep N up to 340; N=340 is a declared narrow loss.
  - Also report over attack rate (3.2 / 10 / 20 pkt/s): A3's margin is +0.92 at 3.2 and +0.22 at 10.
  - A4's margin stays small at every rate, because both detectors read table occupancy.
- **Experiment levels (decided 2026-10-18, in the runners):**
  - PHANTOM Exp 1 delays are 55 / 100 / 200 ms only (25 ms dropped). For the controller attacks A1 and A3, Exp 1 is also run over K = 1–4 compromised controllers, because the p ladder makes p40 = p60. The p runs stay for the ablations' Full arm.
  - N sweeps stop at 340 in PHANTOM, VANGUARD-HF and NEXUS.
  - Exp 2: six speeds (10, 40, 70, 100, 130, 150 km/h) at p = 60 %.
  - Exp 4: six evidence levels (10, 28, 46, 64, 82, 100 %) in both papers.
  - NEXUS: a single seed (seed 1).
- **M11:** counted from the attack start (`audit_cycle_metrics.py`).
- **NEXUS Manhattan thresholds:** `cls_theta_manhattan.json` recalibrated for the new head on benign Manhattan runs (seeds 2,3).
- **AB13:** option (a), with local suspension off.
- **PHANTOM Exp 1 intensity:** spec levels only (1.1 / 2 / 4 × Δmax = 55 / 100 / 200 ms).

## 5. Smoke results on this code (seeds 2,3)

- **Detection:** MOBIGUARD beats its re-matched baseline in 23 of 24 cells. The exception is A3 at N=280, seed 3 (0.963 vs 0.968), which becomes 0.972 with the same-family scoring (offline replay).
- **AB1:** passes on A1/A2 (A2 +0.39).
- **Revocation time:** falls with attack rate.
- **Hydra:** every row rises with K or p.

## 6. Still open

- Full grids not re-run yet: delay intensity and speed sweeps, VANGUARD Exp 2/3, the remaining ablations, NEXUS N1–N3.
- The four papers predate every fix (last edited 10–13 Oct); 35 mismatches were found. They are updated together with the supervisor after the smoke results.
- `~/ns3_g13_apsari` (Demo-GUI branch) is a second copy of the simulator and does not have these fixes.
- 508 `FADE_*` / `routing_fade_per_cycle_*` files from audit runs were written into `~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing` before a path fix. They are not yours: see `docs/audit_leaked_files.txt` and remove exactly those files.
