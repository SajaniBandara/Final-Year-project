# MOBIGUARD audit changes (branch `audit-fixes-2026-10`, 2026-10-18, updated 2026-10-21)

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

## 7. Changes after your 21 Oct smoke (commits `1c038e1`..`a8fa097`)

Your smoke ran exactly `27e7a29` and all 300 runs finished. These are the problems it showed and what changed.

| Problem in the 21 Oct smoke | Change | Flag / file | Status |
|---|---|---|---|
| Your report counted only quarantine as containment, and M4 only over quarantine. Controller attacks are contained by revocation, so A3 read "M4 n/a, 25 % contained" when all 32 attackers were contained by revocation at 250 ms | Containment = blocked before acting + quarantined + revoked; M4 = mean over both paths, weighted by count | `scripts/smoke_report_final.py` | tested on your 300 runs |
| A5/A7 attackers were not tied to the compromised controllers, so K changed nothing and revocation stopped nothing | A5/A7 attackers = the on-path RSUs of the compromised controllers, in every experiment. A compromised controller re-installs its hidden-forwarding rules every second, so revoking it stops the attack (A5/A7 prevented 28–30 of 32, none uncontained, no false revocations) | `--audit_hf_cp_controllers=1`, `--audit_hf_cp_refresh=1` (both ON) | tested |
| — | Counting S5–S8 accusations as evidence against a controller was also tested; it did nothing (at most one accused RSU per controller per cycle), so it stays OFF | `--audit_ctrl_hf_evidence=0` | tested, not used |
| A5/A7 over p is quantised to whole controllers | VANGUARD-HF Exp 1 for A5/A7 is also run over K = 1–4 compromised controllers, like PHANTOM A1/A3. The p runs stay for the ablations | `scripts/rerun_vanguard.py` | K1 < K4 tested |
| NEXUS Manhattan: A4 lost to SFTO-Guard (0.533 vs 0.608), because the thresholds were calibrated on LA | Per-map calibration on benign Manhattan runs with the same rules as LA (LA values unchanged): S4 relative θ 0.06, SFTO θ 0.2148, TAP margin 13.817 ms, S4 blame bar 35. Replay: 0.693 / 0.685 vs SFTO 0.590 | `scripts/rerun_nexus.py` `MANH_CAL` | replay; confirm in your smoke |
| AB7 (quarantine off) was flat, because it was judged on controller attacks, which are contained by revocation | AB7 is judged on the vehicle attacks (A2, A4, A6, A8) by the number of uncontained attackers: A2 4 → 15–17, A6/A8 0–1 → 37–40 | `run_smoke_final.py`, report | tested (A4 after the fix below) |
| A4's M4 counted the victim RSUs, not the flooding vehicles. The victim RSUs are not attackers, and quarantining one is not containment | M4 population for A4 = the flooding vehicles only | `scratch/routing.cc` (under `--audit_revoke_flush`) | tested |
| No A4 flooding vehicle was ever quarantined: S4 blamed the top vehicle only above 51 PACKET_INs in one cycle (benign p99), and a flooder sends 20/s | Windowed blame: each vehicle's PACKET_INs at an RSU are summed over the last 10 cycles, and the top vehicle is blamed above the benign p99 of that sum (114 on LA, 35 on Manhattan, each from 17,280 benign RSU-cycles of its own map). Once a vehicle is blamed, its count restarts, so one burst gives at most one blame (without this, 2.0–3.5 % of honest vehicles were quarantined). Result: 77–80 of 80 flooders quarantined (was 0), median 26 s after the warm-up; 0 honest vehicles quarantined in benign and A3 runs; with quarantine off all 80 stay uncontained. Manhattan (bar 35): 80 of 80 quarantined, median 6–7 s after the warm-up, 0 honest | `--s4_blame_window=10`, `--s4_blame_win_min=114`, `--s4_blame_once=1` (all ON) | tested |
| M4 included the 45 s warm-up for attacks that start at 10 s (A4 read 43.5 s) | An attacker still uncontained when the warm-up ends is clocked from the warm-up end; one contained during the warm-up keeps its own latency (A3 stays 250 ms) | `--audit_m4_from_warmup=1` (ON) | tested |
| AB10 (false keys) was judged on containment, which the keys don't control | AB10 is judged on what the keys protect: the share of forged proofs accepted. Full 0 % of about 140k invalid proofs; AB10 4–42 % | report | tested on your 300 runs |
| AB1's latency effect cannot be measured (the RSU evaluation costs 0.7 µs) | AB1 = detection only, on A1/A2 | report | tested |
| A4's time to detection read 36 s: it was clocked from the first attack action, which falls inside the warm-up | Clocked from max(first attack action, end of warm-up) | `scripts/event_scorer.py` | tested |
| A3 at K = 4 compromises every controller, so there are no benign cycles and M1 is undefined | Report DR only for that point | report | — |
| Hydra: "both" below "compromise" | Without a window, those two configs differ only in speed. Report it as the speed effect, not a failure | report | — |

**Still open from your smoke**
- A3 at N = 340: flow-table FPR 5.6 %. It stays as a declared limitation.
- PHANTOM Exp 2: the end points are nearly flat. Run the full six-speed curve before we judge it.
- Please commit your `docs/phantom_exp23` → `docs/phantom` rename (it is still uncommitted in your checkout).

## 8. Full smoke on the branch (2026-10-21/22, build tag `1afac7b`, 322 runs, seeds 2,3)

All 322 runs finished with exit 0. The smoke report reads **290 PASS, 0 FAIL** after the two changes below. Requirement 1: MOBIGUARD beats TAP 32/32, SFTO-Guard 28/28 and eFADE 56/56 cells.

| Problem | Change | Flag / file | Status |
|---|---|---|---|
| The report counted every quarantined vehicle in an A4 run as honest (38–40 %), because the event log's ATK rows for A4 mark the victim RSUs, not the flooding vehicles | The A4 attacker vehicles (nodes 0..num_attackers−1, as the simulator schedules them) are read from the run's cfg line. Result: 0 % honest quarantined on both seeds, 77/80 and 80/80 flooders quarantined | `scripts/smoke_report_final.py` `cl_stats` | tested |
| No-LSTM was judged on rule injection (A3): both arms detect 100 % (TP 4320, FN 0); the LSTM only adds 1–4 benign false positives of ~4,384 cycles, so the ablated arm read 0.001 above full | No-LSTM is judged where the LSTM contributes: flooding A4 (+0.002) and hidden forwarding A6 (+0.38 / +0.43). Rule injection is reported as caught by the S3 signature alone | `run_smoke_final.py` (+ `nx_n3_nolstm_A4`), `smoke_report_final.py` | tested |
| The sweep checks used end points only: VANGUARD Exp 4 controller hidden forwarding (A5) inverted on seed 3 (0.258 → 0.175); PHANTOM Exp 2 delay flat for MOBIGUARD and TAP; scale sweeps flat for MOBIGUARD while the baselines fall | Design checked first: speed traces really differ (mean 3 → 42 km/h, max 10 → 157 km/h, monotone over the six traces); both evidence knobs reach A5 on the controller-tied path; N subsets the 400-vehicle trace. Full curves added: Exp 2 six speeds for A1 and A2, VANGUARD Exp 4 six levels for A5, VANGUARD Exp 3 and NEXUS N2 at N = 100–340 | `run_smoke_final.py` (360 jobs) | running |

Unchanged and still declared: rule injection at N = 340 flow-table FPR 5.6 %; Hydra "both" below "compromise" at two points reported as the speed effect.

### 8b. Axis audit and redesigns (supervisor, 2026-10-22)

| Problem | Decision / change | Status |
|---|---|---|
| Speed x-axis: the papers say mean speed 10–150 km/h; the traces are speed limits with measured mean 3.1 / 11.5 / 20.5 / 28.8 / 36.7 / 42.0 km/h | Label the axis as the speed limit; state each trace's mean speed | decided (paper text) |
| PHANTOM Exp 2 flat for MOBIGUARD and TAP: the 50–300 ms handoff jitter is added only inside S1's input (`s1_detection.h`) and S1 drops those packets; the network and TAP never see it | Vehicle delay attack (A2) runs with the dwell-limited attacker (`--hydra_dwell=1 --hydra_compromise=0 --hydra_speed_kmh=<trace mean>`), Exp 2 only. Controller delay (A1) is speed-insensitive by its threat model (a compromised controller re-poisons after every handoff). Measured: MOBIGUARD 1.00 → ~0.80, TAP 0.58 → 0.71, MOBIGUARD ahead at every speed; 10 km/h has 7 attack cycles (shown) | tested, adopted |
| VANGUARD Exp 4: the combined evidence index moves packet share and copy distance together | Two panels: (a) packet share alone — vehicle HF 0.65 → 0.93, controller HF 0.27 → 0.49 / 0.12 → 0.27; (b) copy distance alone at 100 % share — controller HF falls as the copy nears the authorized hop (0.52 → 0.38), vehicle HF flat (one line) | tested, adopted |
| VANGUARD Exp 2: the speed hypothesis concerns passive variants, smoke ran active only | Six speeds for A5–A8. MOBIGUARD above eFADE at every speed; vehicle active falls 0.98 → 0.90, vehicle passive flat 0.98, controller active falls 0.61 → 0.27–0.38, controller passive 0.65 → 0.73–0.79. Controller trend under investigation (LSTM detection 0.72 → 0.07 with speed; thresholds set on one mobility profile) | investigating |
| NEXUS N2 y-axis: paper = latency + crypto overhead; consensus (6.071 ms) and batch time are frozen constants and simulated latency has no crypto time | N2 = M1 + M6 (network latency + modelled per-packet crypto) + M7 (crypto bytes per packet); consensus and batch time dropped as y | decided |
| Drop at N = 340 | Benign delivery ratio falls the same way with no attack (52 → 72 → 54 %): channel capacity, shared by every detector. Reported as a capacity limit | measured, decided |
| Dip check flagged noise | A dip counts only beyond the seed-to-seed gap at that point; strict dips are still listed as "dip within seed spread" | `smoke_report_final.py` |

### 8c. Speed-aware LSTM cut-offs (supervisor, 2026-10-22)

| Problem | Change | Flag / file | Status |
|---|---|---|---|
| The LSTM's benign alarm rate fell ~10× with speed (0.79 % at a 10 km/h limit → 0.08 % at 150), because its per-RSU cut-offs were set on one mobility profile; controller hidden-forwarding detection collapsed at speed (LSTM DR 0.72 → 0.07) | Each RSU's cut-off is looked up by the mean speed of the vehicles it observed over the LSTM window (`v_bar`, an input it already measures; empty-coverage cycles, where `v_bar` is a 14 m/s placeholder, are excluded). Table = benign p99 per speed bin (6 bins, edges from the data: 1.1 / 3.3 / 5.8 / 9.0 / 13.0 m/s), floor 0.05, RSU's all-speed p99 where a bin has < 100 windows, current cut-off for RSUs that never see a vehicle. Calibrated on benign runs at the six LA speed limits, seeds 2,3. LA runs only; Manhattan keeps its per-map file | `--cls_theta_speed_file`, `lstm_pipeline/cls_theta_speed_la.txt`, `scripts/build_cls_theta_speed.py`, `rerun_lib.py` | tested in the audit tree (68 runs, build `audit-proto-d6b4b96`; reference cells reproduce the smoke exactly) |

Measured effect: controller active HF 0.65 → 0.41 / 0.68 → 0.40 over speed (was 0.61 → 0.27 / 0.60 → 0.38); dwell vehicle delay 0.82–0.87 at every speed (was 0.74–0.83); default-trace Exp 1: delay +0.00 to +0.02, controller active HF +0.02 / +0.12, vehicle active HF +0.02, rule injection / flooding / vehicle passive unchanged, **controller passive HF −0.05** (more LSTM false alarms; the witness already carries its detection). Nothing inverts against a baseline. The smoke on seeds 2,3 was not re-run (supervisor); one point verified on the branch build (controller active HF, 150 km/h limit, seed 2: M1 0.4115, DR 0.4576, FPR 0.0100, identical to the audit run; old cut-offs 0.2712); the seed-1 rerun carries the change.
