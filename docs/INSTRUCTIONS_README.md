# Supervisor instructions: working README

Source: supervisor messages of 2026-10-08 (15:09 and 15:40), reply to `STATUS_REPORT_4PAPERS_2026-10-08.md`.
**This file is the single tracker. Update it after every completed task** (tick the box, add a line to the Log at the bottom).

**Priority rule: PHANTOM first.** PHANTOM is the author's own paper. When two tasks compete, do the PHANTOM one.
Paper order for runs and write-up: PHANTOM, VANGUARD-HF, Hydra, NEXUS.

## Papers

| Paper | Source file | Scope |
|---|---|---|
| **PHANTOM** (priority) | [phantom_updated.tex](phantom_exp23/paper/phantom_updated.tex) (folder `docs/phantom_exp23/`) | Selective time delay, S1-S4, Exp 1-5, AB1-13 |
| VANGUARD-HF | [vanguard_hf.tex](vanguard_hf/vanguard_hf.tex) (folder `docs/vanguard_hf/`) | Hidden forwarding, S5-S8 |
| Hydra (IEEE Networking Letter) | [ieee_letter_hydra.tex](hydra/ieee_letter_hydra.tex) (folder `docs/hydra/`) | 8-variant taxonomy, compromise x mobility |
| NEXUS / selective (IEEE) | [ieee_selective_nexus.tex](nexus/ieee_selective_nexus.tex) (folder `docs/nexus/`) | Joint-detection / selective-delay article |

Older drafts for reference only: `phantom.tex`, `main_original_paper.tex`, `main_patched_2026-09-13.tex`.

## Standing rules

- **No full reruns until Step 1 and Step 2 are done.** Any sweep running before that is invalid and must be stopped.
- Final runs: **180 s, seed 1**, a **10 s smoke check before every batch**.
- Tag the binary and write its **commit hash into every output**.
- Exp 5 and the matching points of Exp 1-3 must come from the **same runs**; add a check that flags one config giving different numbers.
- **Opposite-direction ablation = bug until proven otherwise.** Do not reword, do not explain away, do not plot. Send per arm and per p: TP, FP, FN, TN, firing count of every detector flag (rules, LSTM, witness), quarantine events, actual value of the ablated variable. Also run the pair once with enforcement OFF.
- Report **block-level M1** for every method (TAP, SFTO, FADE included) with the **same benign-p99 recalibration**. No handicapping, no tuning against baselines, do not tune the 14-42 % FPR; fix counters (2a), report, disclose FPR in tables. Supervisor decides the narrative after the numbers.
- Do not make design changes to penetration scaling without asking; propose only.
- Wording: variants are **simulated separately and pooled**. Never write "simultaneous" or "concurrent".
- Shared host: check `uptime` / `pgrep -af scratch/routing/routing` before launching. Disk is ~97 % full.

## Step 1: Gurobi (first; send before/after note when done)

- [x] Fill velocity and acceleration from the mobility model in solver inputs
- [x] Drop inactive vehicles (rows at 0,0)
- [x] Startup checks: abort if velocities not finite, or if no pairs reach the optimiser
- [x] Compare **3 configurations before vs after**, including **180 s wall time** (optimiser now actually runs)
- [x] State solver version (bundled licence OK for 4-variable models) for the paper
- [ ] Re-check Exp 2 speed sensitivity afterwards (link lifetimes were carrying no mobility info)
- [x] **Send the supervisor a short note with before/after numbers** -> drafted in [STEP1_GUROBI_NOTE_2026-10-08.md](STEP1_GUROBI_NOTE_2026-10-08.md), not yet sent

## Step 2: logging and metric fixes (before any rerun)

- [ ] **2a** `cur_*` = true per-cycle deltas; `avg_*` excludes warm-up; 95 % CI from post-warm-up per-cycle values
- [ ] **2b** Per-cycle/per-event series for M4, M7, M10, M11, witness precision/recall
- [ ] **2c** Runner refuses/deletes an existing `run_tag`; **delete the 210 contaminated files** (done, see log); score from raw run files only; delete stale score files (done, see log)
- [ ] **2d** UCR = duplicates reaching an unauthorised destination **undetected** (fix code, keep the paper definition)
- [ ] **2e** Latency: replace wall-clock crypto timings with constants measured once on an idle host, injected as simulated delays
- [ ] **2f** p=100: no benign RSUs so MCC undefined; plot DR there
- [ ] **2g** Ground-truth labels: check how positives are labelled per block; labels must be event-based (positive only if an attack action was attempted in that block). **Report findings to the supervisor BEFORE changing scoring.** Likely cause of inverted AB8/AB9.
- [ ] **2h** Archive old results (disk 97 % full; 49 GB is `bc_detection_log*`)
- [ ] **2i** Fix node-array cap so N = 220, 280, 340, 400 run (Exp 3, all papers)

## Step 3: reruns (only after Steps 1-2)

- [ ] PHANTOM Exp 1-5 at 180 s, seed 1
- [ ] VANGUARD-HF Exp 1-5 at 180 s, seed 1
- [ ] Hydra, NEXUS via the pooled design below

### Flat or odd results

- [ ] Exp 1 intensity: lines for A1 and A2 only; metric = detection delay or S1 recall per level (TVR is binary); add one level near the detector threshold
- [ ] Exp 1 penetration: report whether penetration scales malicious RSUs/flows for A1/A3 (p=40 == p=60 via controller ladder). **Propose, do not implement**
- [ ] Exp 2: report benign false violations and baseline FPR by speed; split TVR into benign and attack parts (10 km/h > 140 km/h looks inverted); recheck after Gurobi
- [ ] Exp 4: use six AOEI values (0.10, 0.28, 0.46, 0.64, 0.82, 1.0); confirm raw files differ before scoring
- [ ] VANGUARD: report FADE FPR; call the baseline "adapted FADE" and describe the adaptation in setup

### Ablations

- [ ] **AB8**: verify S3 flag firing count is 0 in ablated arm (f_unauth forced to 0 in rule engine and LSTM input); fix substitute if not. Final figure: M11 plus unauthorised FlowMods committed/blocked vs p (p=0 n/a). M1 only if comparable
- [ ] **AB7, AB9, AB12**: find why M1 rises when defence is removed (AB9 0.78 vs 0.62), labelling (2g) first. Figures: M4, M5 (infinite in ablated arm is the result), M11, M6 for AB7. No M1 line unless comparable
- [ ] **AB10**: compromised controller accepts every invalid proof (currently 31-47 % at p=40, substitute wrong; fix). Measure S2 flag recall on forged-key packets
- [ ] **AB11**: probe through the real verifier with real key material; accepted proofs feed the detector; plot S2 recall vs time after revocation
- [ ] **AB1**: confirm RSU-only mode gets the same inputs; redo substitute if RSU needs OBU output for S1/S2
- [ ] **AB5**: planned grid rho = 0, 0.05-0.25 (extras fine); show rho=0 against retraining spread; disclose 50x scaling replaced sign flip
- [ ] **AB13**: S1 only; delays ~18, 21, 25 ms at 10, 60, 140 km/h; false violations vs detector's own threshold, plus S1 recall
- [ ] **AB3**: zeroed column (not dropped). **AB2**: count raw rows leaving each RSU for M10
- [ ] AB2/3/5: recollect at 180 s after Gurobi fix, retrain; retrain final model **3x offline** to measure training noise
- [ ] Text: AB4 proof cost is a modelled commitment, not a real STARK; AB12 overlaps AB9

### Hydra / NEXUS

- [ ] Joint 8-variant mode **cancelled**. Run each variant separately (same trace, seed, p, 180 s, same models), pool: macro MCC over 8 plus per-variant. Out-of-scope baseline = zero detection
- [ ] NEXUS N3: run each of the four configurations the same way (switches exist)
- [ ] Manhattan: small real OSM extract (a few km2, osmWebWizard), same vehicle counts as LA, no netgenerate stand-in
- [ ] Hydra: implement dwell window w = 2R/s for DP attackers; compromise removes it


## Supervisor reply 2026-10-08 night (BINDING; supersedes earlier wording where it differs)

**Nothing from the latched scoring may be quoted again** (incl. the 300 s SOTA table, the 14-42 % FPR, all M1/DR/FPR to date). AB8/AB9 inversions count as explained only when the gate passes. M1 is **not** a valid before/after check for Gurobi (old scoring). Build in **one tagged build**; send **one package** (definitions per variant, test results, gate table, Step 1 items). Do not wait for the supervisor before building.

### Package item: Step 1 extras
- [x] a) before/after table + solver version (in STEP1 note; M1 columns invalid)
- [x] b) (done: 60 and 140 km/h traces are the same traffic) mean and median link lifetime at 10, 60, 140 km/h and share of pairs reaching the solver (can speed matter now?)
- [x] c) (done: none at 0,0; parked-not-yet-moving vehicles are NOT excluded, proposal in package) confirm no pair involves a vehicle at (0,0) or not yet inserted (9,364 in-range pairs = 47 % of pairs?) and that startup checks are in

### Event-based labels (2a + 2g are one change)
1. Unit = node x routing cycle. A 10 s block = sum of its cycles, one flag per node per cycle.
2. **Positive**: node performed an attack action in that cycle that reached an honest node, even if blocked afterwards. Unauthorised FlowMod rejected by quorum still counts (committed vs blocked = M11). Attempts that never leave a quarantined node are not positives.
3. **Flagged**: any detector alarm on the node. An alarm covering a window is credited to every cycle of its window in which the node attacked. If it did not attack anywhere in the window, FP in the cycle the alarm was raised. A late alarm after quarantine must never become an FP.
4. A quarantined node is **not scored from the next cycle**. Report false quarantines of benign nodes as a count.
5. Scoring reads **no latched state**. TAP, SFTO, FADE emit per-cycle alarms and go through the same scorer (not their own running MCC/latched flags). **Tell the supervisor whether each is scored on the same run as LRAD (quarantine active) or on its own run.**
6. Log per cycle as plain integers: TP, FP, FN, TN, firing count of every flag (rule flags, LSTM, witness), quarantine events. Headline M1 = MCC of counts summed after warm-up. CI from per-cycle values, skipping cycles where MCC undefined (**report how many**). MCC undefined at p=0 and p=100: plot FPR at p=0, DR at p=100.

### Tests before any batch
- [x] a) (PASS, scripts/test_event_scorer.py) Synthetic log: A attacks cycles 3-5, quarantined end of cycle 5; one alarm raised in cycle 6 covers cycles 3-6; benign B flagged only in cycle 4. Expect A TP in 3,4,5, not scored from 6, no FP in 6; B one FP in cycle 4, TN elsewhere.
- [~] b) (scorer invariants PASS in test_event_scorer.py; 15 s sim smoke A1/A3/A5 PASS: TP+FN and TN+FP vary per cycle, sum = scored nodes) 10 s smoke: TP+FN and TN+FP change over time (today constant 27 / 441); TP+FP+FN+TN = scored nodes every cycle; per-cycle sums = pooled counts; flag nothing/everything -> MCC 0; flag exactly the positives -> MCC 1.

### GATE before any full rerun
PHANTOM **AB7, AB8 (A3), AB9, AB12** at p=40, 180 s, seed 1: full and ablated arm, each with enforcement ON and OFF. Say in one line what the enforcement-off switch turns off. Add benign anchor p=0 and send per-cycle FPR for LRAD, TAP, SFTO.
Per arm send: TP, FP, FN, TN, firing count of every flag, quarantine events, actual value of the ablated variable, M11, M4, M5, old latched M1 next to new M1 from the same run. Say which scoring path gave the inverted AB8/AB9 numbers (avg_MCC, cur_MCC or the block scorer) and show it reads latched state.
Accept the fix only if:
- a) AB8: S3 firing count = 0 in ablated arm; with enforcement off, ablated M1 not above full arm.
- b) AB9: enforcement off, ablated M1 not above full arm beyond the CI.
- c) AB7 and AB12 (mitigation only): enforcement off -> both arms same M1 within CI. AB7 ablated = full arm with quarantine suppressed, so must match full arm with enforcement off; if not, say what differs.
- d) Enforcement on: AB7 M4 unbounded, AB9 M5 undefined, AB8 and AB12 M11 up. M1 stays out of these figures (not comparable with enforcement on).
If any check fails: bug in substitute or scoring. **Stop, send the table, do not explain away, do not start full reruns.**

2b-2f, 2h, 2i and the SOTA / flat-result / ablation / NEXUS / Hydra items stand (no tuning against baselines or FPR).


## Supervisor reply 2026-10-09 (BINDING; supersedes the rules above where it differs, incl. rule 4)

**Answers to the six questions**
1. **Enforcement OFF = detection only**: no quarantine, revocation, failover or isolation, and none of the baselines' own mitigation (TAP defaulter list). Compare M1 between two runs only if **TP+FN is identical**; show **DR and FPR beside M1**. (Full arm at its own DR/FPR scores 0.83 with 32 attackers instead of 16: attacker count explains most of the 0.73 vs 0.87 gap.)
2. **A3 and A4 get a STATE label** (S3/S4 test table state): a node is positive from its first unauthorised install until the last unauthorised entry has aged out or been removed (A4: the victim RSU). Alarms inside that interval are true. A1, A2, A5-A8 keep action labels. Check whether the 485 S3 FPs in the full arm sit on the revoked controller's RSUs (counted true they lift the full arm to 0.835).
3. **DROP RULE 4** (supervisor's mistake). Score every node in every cycle. Report false quarantines, and TAP's list size, as a separate count.
4. **M11 = UFCR = share of unauthorised FlowMods blocked**: AB8 ablated should read 0, AB12 should collapse. AB12 today only logs. A legitimised FlowMod must set f_unauth to 0 for that entry, count as committed in UFCR, and the cancelled penalties must stop the quarantine. **Say what the 178 FlowMods are** (same count in every run).
5. **Speed traces: yes, before any speed run.** Plan sets speedFactor 1.0, so road limits cap the traces (max 60-78 km/h). Raise limits to the target or time-scale the trace. Use **10, 40, 70, 100, 130, 150 km/h**; send **mean, p95, max per trace**, plot against the measured mean, state the method. Feeds AB13, Hydra, NEXUS. Default trace stays.
6. **LSTM on in every final run.** It must be retrained on the new labels (its labels are latched for A3/A4): collect in detection-only mode on the final build, train 3x offline, report the spread. **Off in gate 2.**

**What changes**: with enforcement ON attacks stop inside the warm-up (A3: 0 positives, A1: 8), so M1 cannot be read from closed-loop runs. **M1/DR/FPR for Exp 1-5, the SOTA tables and AB1-AB5 come from detection-only runs; every other metric from closed-loop runs.** Send run count and ETA for both on the six machines.

**BUILD (one commit, no "+dirty" in anything reported)**
- [x] a) answers 1-4 + a check that flags any two arms with different TP+FN
- [x] b) baselines score the RAW decision before their own latch/list (TAP's 0.04 % was an artifact: 260 nodes on its list from 1.1 s). TP+FN must equal LRAD's
- [x] c) vehicles inactive until their first move; ONE warm-up for all runs, after the last start (45 s for N=200)
- [x] d) M4 as in the PHANTOM Discussion (prevention rate, and mean latency over attackers that acted before containment), measured to the quarantine event; AB7 ablated = infinite (1,375 ms was measured from detection)
- [x] e) invariants + 15 s smoke on A2, A4, A6, A7, A8 and FADE
- [x] f) the 10 Gurobi solves that were not OPTIMAL: status, what the code does then, **no silent fallback**
- [x] g) before VANGUARD-HF: do witness alerts count as alarms? (AB6 needs it for S7/S8)

**GATE 2**: same 20 runs, LSTM off, plus the benign anchor. Accept if:
- a) AB8 off: same TP+FN as full arm, S3 raw 0, ablated DR and M1 not above full beyond the CI
- b) AB7, AB9, AB12 off: same TP+FN as full arm, counts identical or every difference explained
- c) ON: AB9 M5 undefined, AB8 UFCR 0, AB12 UFCR collapses, AB7 M4 infinite
- Anchor, no tuning: S1 and S4 false-alarm rate **per decision** and per node-cycle, share in the first 60 s, how many RSUs give 80 % of them (paper says S4 calibrated at 1 % and discloses 19.17 % at the OBU stage: state the FPR correctly).
- If anything fails: **stop and send the table; do not start the reruns.**


## Supervisor reply 2026-10-09 (late): GATE 2 ACCEPTED. This message is the whole plan.

**ORDER OF WORK**
1. - [x] (done: commit 3683114, tag clean; calibration tooling ada087a; smoke passes) **One commit, one new tag, no +dirty**: LSTM label switch; items 2b, 2d, 2e, 2f, 2i; the M4 change below; gate-2 acceptance checks as **automatic assertions at the end of every batch**, with **TP+FN equality for TAP and eFADE on 180 s runs** added. If one fails: stop only that experiment, send its table, carry on with the rest. Then a 15 s smoke.
2. - [~] (stage 1 + stage 2 done on seeds 2,3, docs/CALIBRATION_2026-10-09.md; WAITING for the supervisor's S1 setting, then freeze + tag + verification runs) **Calibrate once, on validation seeds that are NOT the reported ones.** U_thresh by the paper's own rule (best MCC at FPR <= 1 %). S1 with handoff-jitter suppression ON and OFF. Send per setting: S1 and S4 false-alarm rate **per decision and per node-cycle**, A1 DR, false quarantines, S1 alarms per 15 s bin after warm-up. **Supervisor chooses the S1 setting the same day.** Then set **TAP, SFTO and eFADE on the same seeds to LRAD's false-alarm rate per node-cycle.** Freeze thresholds in the build and tag it. ("No tuning against the FPR" meant the reported runs, not this.)
3. - [ ] **LSTM**: collect in detection-only mode on the frozen tag, train 3x offline, report the spread, then LSTM ON in every final run.
4. - [~] (corrected run count computed: 1,779 simulations = 998 DO + 781 CL, plus 57 offline trainings; scripts/run_count.py) **Reruns on the frozen tag, seed 1, both families (detection-only and closed-loop), order: PHANTOM, VANGUARD-HF, Hydra, NEXUS.** Send each paper's tables as it finishes. **First send a corrected run count**: the 854 left out the VANGUARD-HF ablations, the TAP and eFADE runs, and the retrains for AB2, AB3, AB5. The rest of section 10 of the gate-2 package comes with its paper.

**M4 (supervisor's mistake)**: for an attacker served by a controller that gets revoked, containment is the revocation if it comes first. Full A3 shows 16 of 32 uncontained and AB8/AB9/AB12 show 0 (reads as the ablations containing more). Expected: the 16 are the revoked controller's RSUs; **tell if not**. **Report "contained by quarantine" and "contained by revocation" as two counts.**

**SPEED TRACES**: ignore the "plot against measured mean" line. Label the axis with the road speed limit 10-150, say so in the paper, give measured means in a table. **Before Exp 2 send the share of vehicles still moving at 50, 100 and 150 s for each trace** (they park after their trips).


## Supervisor reply 2026-10-09 (night 2): three answers, ONE PROBLEM TO SOLVE BEFORE FREEZING

**ANSWERS**
1. **S1 ON.** ON must reach every consumer of S1 timing evidence: the flag, the trust update and the LSTM input. **Tell what triggers the suppression, its window length, and confirm it uses only what a real RSU can observe, not the jitter injector's flag. If it uses the injector's flag: STOP and tell.**
2. **M7 constants accepted, no crypto-delay injection; leave the simulator clock alone.** Measure M7 once on ONE idle machine, state the CPU, use those constants on all six. **M6 = simulated delivery time + constants for the verifications on the packet's path, shown as TWO columns.** Every final run has crypto ON except an arm that ablates crypto (AB4, N3 No Crypto). **Put the crypto flag in the run header and assert it is equal across the arms of a figure.**
3. **VANGUARD-HF ablations = AB1 to AB12 on S5 to S8, no AB13.** AB3 = pi_hop, AB4 = the hop proof, AB6 = the witness, AB5 sweeps the poisoned fraction, AB11 the steps after revocation, the rest sweep p. Make the list match and **send the count**. **Parked vehicles: in every speed trace a vehicle that reaches the end of its route drives it back, repeating until the run ends. Assert that the share moving at 50, 100 and 150 s is within 5 points across all six speed traces; send the table with the default trace added.**

**THE PROBLEM**: benign false quarantines are identical with S1 on/off ([61, 67]) and A1 true quarantines too (23, 21): quarantine does not read the S1 flag, and S4 cannot explain 61/67 (its alarms sat on 10 RSUs in gate 2). A benign run with 60 quarantines is the first thing a reviewer sees.
- On a **benign run, seed 2**, log each quarantine: node, node type, time, and the **trust decrements behind it by source** (each S flag, witness, batch verify, delay proof, hop proof, controller penalty). **Send the breakdown.**
- Run **T_min = 0.3, 0.5, 0.7 on seeds 2 and 3 (benign, A1, A3)**; take the value with the best MCC of "node quarantined" vs "node is an attacker", pooled over those runs, **subject to at most 5 % of honest nodes quarantined. If none reaches 5 %, STOP and send the table.**

**FREEZE AND VERIFY**: freeze U_thresh 0.37, S1 ON and the T_min result. **Rerun the 22 gate-2 runs on seed 2, plus a benign closed loop on seeds 2 and 3.** All assertions pass, plus: every run has **exactly 135 scored cycles and a clean exit** (calibration pooled 51,712 node-cycles where six runs give 51,840: **say which 128 are missing**); **no honest controller is ever revoked**; **AB7 asserts quarantine-contained = 0 and never-contained > 0**. Thresholds are set ONCE on the default trace and never reset for speed, N or p.

**LSTM AND BASELINES**: the LSTM trains on **seeds 6 to 8 only** and validates on **2 and 3**. With it ON, measure the full LRAD benign rate on seeds 2 and 3, **match TAP and SFTO to that rate, and freeze again** (current matches are for LRAD without the LSTM).

**N SWEEP**: N = **100, 160, 220, 280, 340, 400** (not 300). **Nested subsets of one 400-vehicle trace (fixed random order), all departing within 0 to 44 s**, so the 45 s warm-up holds for every N.


## Supervisor reply 2026-10-10: package accepted; TWO FIXES (3, 4) FIRST, THEN START THE RERUNS WITHOUT WAITING

**ANSWERS**
1. Speed assertion = **window average**.
2. AB7: assert **contained by quarantine = 0**; report contained-by-revocation with its latency; **drop "never contained > 0" for closed loop**.
3. **S4 cascade**: blame the vehicle with the highest packet-in rate **only if that rate is above the benign p99 (seeds 2 and 3), and never a vehicle already blocked.** Then closed-loop **A3 and A4 on seeds 2 and 3 must show <= 5 % honest nodes quarantined, attackers still contained.** Keep T_min 0.30 if that holds.
4. **LSTM: use the paper's rule = the classification head with a per-RSU benign quantile threshold (alpha 0.01, floor 0.05).** The current bar is only its high-confidence tier. The head needs attack windows: **run A1-A8 at p 20, 40, 60 on seeds 6-8, detection only, and retrain on the new labels. Keep head or bar, whichever gives the better pooled MCC on seeds 2 and 3. Re-match TAP and SFTO, retag.**
5. S1 baseline: **leave it.**
6. **N = 200: no**; Exp 5 gets its own default runs.
7. **Start: yes.**

**START**: 5 s smokes are too short (scoring starts at 45 s). **Smoke = one full 181 s run per paper.** Go when fixes 3, 4 and the smokes pass, without waiting. **Order: PHANTOM, VANGUARD-HF, Hydra, NEXUS.**
At the end of EACH paper print: (i) failed assertions; (ii) ablation points where the ablated arm beats the full arm on its own metric by more than the CI; (iii) series flatter than their CI. Explain each in one line or fix it. **Flat by design: AB7, AB9, AB12 M1 in detection-only; AB8 composite M1 on A3.** Stop only the paper that fails.

**AUDIT, in parallel with the runs**: one person per paper, 3 h box. Compare LaTeX and code equation by equation and parameter by parameter. **One page per paper: paper says / code does / same or different.** Where different, build the paper's version behind a flag, run seeds 2 and 3, keep the better, ties to the paper. **Seed 1 never decides.** A kept change means retag and rerun the papers it touches. Send each paper's tables with its audit page. Check first:
- a. S5-S8 scored against the **accused node, not the RSU that saw it** (paper: suspect, not observer). A5 and A8 false alarms of 8.7 % and 10.7 % vs 0.9 % benign look like the wrong node.
- b. Witness: **2f+1 distinct verified alerts (f = 1, window 10 s)** issue the penalty and count in the S7 and S8 score. AB6 switches both off. If AB6 leaves S7/S8 M1 unchanged, it is not wired.
- c. Eleven LSTM features with the corrected destination diversity; rule conjuncts and windows as written (S6 30 s, S7 10 s); contained nodes no longer accused; NEXUS N3 substitutes as in the plan; Hydra with no defence.
- d. **TAP quarantines 92 honest nodes (34.85 %) in a benign run: say why in one line.**
- Do not tune a baseline to win a row. If one beats us, send the row.

**Delete the 149 GB of old logs. Tell me when the Manhattan extract is ready; Hydra and NEXUS wait for it.**

## STANDING SPECIFICATION: 4-paper split, ablations, SOTA experiments (supervisor, restated 2026-10-11; re-read before building or running any experiment)

Supervisor message 2026-10-11: "Provide the 4 paper split SOTA and ablation experiment instructions again and fully verify whether experiments are properly implemented. Any code bug in the experiments gives wrong results." Verification documents: `EXPERIMENT_VERIFICATION_v2_2026-10-11.md` (current), `..._2026-10-10.md` (superseded).

**Rule for every ablation (no exception):** the disabled mechanism is replaced by a passive substitute that produces output in the SAME FORMAT the full mechanism would have produced, so the downstream pipeline stays intact; only the QUALITY of the output changes. An ablation that breaks the pipeline is uninformative and must not be run.

**Two fixes required before any experiment (both done):** (1) TCAM: legitimate flow-rule timeouts drawn 9-22 s (zone residence), attacker in the slow regime 3.2-40 pkt/s; (2) threshold = non-parametric 99th percentile of the benign error per RSU validation split (not z = 2.326).

**Baselines, same three in both Elsevier papers:** B1 TAP, B2 SFTO-Guard, B3 FADE. N/A where out of scope. SOTA configurations in every experiment: Full and Lightweight (PHANTOM Lightweight = OBU only: S1 + S2-partial with mobility-adjusted thresholds, HMAC-SHA3-512, local forwarding suspension, no ML-DSA/STARK/LSTM/blockchain quarantine; VANGUARD-HF Lightweight = HMAC only, no active HF detection; NEXUS Lightweight = same as PHANTOM, S3-S8 no output).

| | PHANTOM (S1-S4) | VANGUARD-HF (S5-S8) |
|---|---|---|
| Exp 1 | p {0,20..100} x {1.1, 2, 4} x Delta_max (Delta_max = 50 ms); M1, M2, M4, M6, M10, M11 | p {0..100} x forwarding intensity {25, 50, 100} %; M1, M3, M4, M6, M10, M11, M12 |
| Exp 2 | speed {10, 40, 70, 100, 130, 150}, speedFactor 1.0, speedDev 0.0, **default p = 60 %** (supervisor 2026-10-11); M1 (mobility-stratified), M2, M4, M6 | same speeds, p = 60 %; M1, M3, M4, M6 |
| Exp 3 | N {100, 160, 220, 280, 340, 400}, p = 40 %; M1, M2, M4, M6, M7 | same, S5-S8; M1, M3, M4, M6, M7 |
| Exp 4 | AOEI {0.10, 0.28, 0.46, 0.64, 0.82, 1.0}, selectivity only; M1, M2, M4 | same AOEI, selectivity AND copy-destination divergence d_div (anchors (0.25, 10 %, 0.8), (0.5, 25 %, 0.5), (0.75, 75 %, 0.2), (1.0, 100 %, 0), interpolated); M1, M3, M4, M12 |
| Exp 5 | per variant, default settings; M1, M2, M4, M6; B3 N/A | per variant; M1, M3, M4, M6; B1, B2 N/A, B3 partial (S5/S6) |

**Ablations (x = p {0..100} unless stated; M = metrics):**
- AB1 dual mode: OBU off, D_OBU = 0, RSU-only, local forwarding suspension off (M1, M4, M6).
- AB2 federated vs centralised LSTM, same architecture, thresholds from each RSU's local validation split (M1, M10).
- AB3 zero the pi_delay column (PHANTOM) / pi_hop column (VANGUARD) in training and inference; proof still gates the rules (M1 per variant).
- AB4 PHANTOM: b_delay = wall-clock comparison; VANGUARD: b_hop = direct policy table lookup; same signal, no privacy (M1, M7, M10).
- AB5 BRFA-v2 vs FedAvg, x = poisoned RSU fraction {0, .05, .10, .15, .20, .25} (M1, M8).
- AB6 (VANGUARD only) witness penalty suppressed at the 2f+1 crossing; witnesses, receipt log and R_anom stay (M1 S7/S8, M3, M12).
- AB7 trust updates and logging continue, only SC.Quarantine suppressed (M1, M4 = infinity, M6).
- AB8 no endorsement quorum, f_unauth = 0 so S3/S5 never fire (M1, M4, M11).
- AB9 single fixed controller, no trust score, no SC-Revoke, no failover; compromise at p >= 33 % (M1, M4, M5 = infinity, M11).
- AB10 controller-issued keys; a compromised controller forces b_delay = b_hop = 1 (M1 S1/S2, M11).
- AB11 no key rotation after RSU revocation, x = steps 0-5 after revocation, p = 40 (M1, M11).
- AB12 controller write access; retroactive legitimisation, cancelled penalties (M1, M4, M11).
- AB13 (PHANTOM only) static S1 threshold calibrated once on a benign 60 km/h run, x = speed {10, 40, 70, 100, 130, 150} (M1, M2).

**NEXUS (system-level, all eight variants simultaneously, Manhattan, 5 seeds, 300 s in the original brief; supervisor 2026-10-08 later changed to separate runs pooled, single seed, 180 s):** N1 p sweep with all baselines out of scope; N2 N {100..400} at p = 40 %, M7 for NEXUS only; N3 four configurations: Full, No-Crypto (HMAC + direct comparisons in the ZKP positions), No-LSTM (per-feature global 99th percentile detector, uniform broadcast, TCAM gate kept), No-ZeroTrust (single controller, controller write access, controller-issued keys; report p < 33 % and p >= 33 % separately, M5 = infinity, M11 collapse).

**Reading rules:** M1/DR/FPR from detection-only runs, everything else from closed loop; thresholds set once on the default trace; compare M1 across arms only when TP+FN is equal; quote honest-quarantine counts from closed-loop runs.

## Log (newest last)

- 2026-10-08 17:10: Wrote this README. Archived and deleted the 210 contaminated MOBIGUARD CSVs (restarted cycle counters, 46 MB) to `~/ns3_g13/archive/contaminated_MOBIGUARD_20261008.tgz`. Archived and deleted stale score CSVs (`phantom_exp23/exp1..4_scores`, `exp3_scale_scores`, `exp5_table`, `exp_ci_180`; `vanguard_exp23/exp2,3_scores`, `exp5_table`) to `~/ns3_g13/archive/stale_score_csvs_20261008.tgz`. Clean 180 s ablation score files kept.
- 2026-10-08 17:48: Misaligned Exp 2/3 sweep and all routing sims stopped (host idle, load 0.35). Partial output from that sweep is unreliable (pre-Gurobi-fix, cumulative cur_*) and must not be scored.
- 2026-10-08 20:10: Step 1 done except Exp 2 recheck. Solver input from mobility model, checks added, plus Threads=1 and SUBOPTIMAL handling. Optimiser now sees ~5,490 pairs/call. 180 s run now ~63 min vs ~4.5 min (94 % in solver). Note in docs/STEP1_GUROBI_NOTE_2026-10-08.md. Decision needed on solver speed-up before reruns.
- 2026-10-08 20:56: Supervisor chose constant-velocity solver (acceleration dropped; out-of-range pairs were already skipped). Gurobi QCP validated vs closed form (0/9364 mismatches). 180 s run back to ~265 s wall (solver 57 s). Step 1 complete except the Exp 2 speed recheck (a 4-run batch, to do with the first PHANTOM rerun). Next: Step 2.
- 2026-10-08 21:10: Step 2a/2g investigation (read-only). `cur_MCC/DR/FPR` come from `calculate_security_detection_metrics()` (routing.cc ~117570), which each cycle zeroes sec_TP/FP/TN/FN and recounts them over ALL nodes from `is_malicious_node[v][n]` and `is_detected_node[v][n]`. Both are latched node STATES (a node stays detected once flagged; stays malicious while it is an attacker, A1/A2 gated by a latch that only ever turns on). So `cur_*` is a state snapshot, not a count of events in the cycle, and a true "delta of the counters" does not exist. 2a and 2g are the same fix: per-cycle event labels. Awaiting supervisor go-ahead before changing scoring.
- 2026-10-09: Supervisor approved event-based labels (see section above). Working order: implement labels+logging in one tagged build, synthetic test, 10 s smoke, then the AB7/8/9/12 gate.
- 2026-10-09: Event-based scoring BUILT (build tag in scratch/build_tag.h via scripts/stamp_build.sh). Pieces: scratch/event_log.h (raw per-cycle events: ACT from the existing send-side ground-truth counters, ALM from record_detection_event / TAP / SFTO / FADE raw decisions, QUA, FIRE, WIT), scripts/event_scorer.py (rules 1-6), scripts/test_event_scorer.py (18 checks pass). Positives = attack actions after the quarantine-enforcement check; scored node = RSU (vehicle attackers/alarms attributed to covering RSU). MOBIGUARD CSV gets a trailing build_commit column. Next: gate runs (AB7/8/9/12, p=40, 180 s, enforcement on/off).
- 2026-10-09: Gate run (20 runs) and package written: docs/GATE_PACKAGE_2026-10-09.md. GATE NOT PASSED (AB8 A3, AB9 A3, AB12 A3 M1 above full arm with enforcement off; AB12 M11 does not move; AB7 M4 not verifiable). Fixed on the way: alarms were latch-gated (now emitted at raw decision sites); AB8 substitute did not apply f_unauth=0 to S3 (now does, S3 count 0). Stopped; no full rerun. Awaiting supervisor decision on the 5 open points.
- 2026-10-09 (reply 2): Supervisor answers received. Rule 4 dropped; enforcement-off = detection only; A3/A4 state labels; AB12 must collapse UFCR; speed traces to be rebuilt; LSTM on for final runs (retrain). Working on BUILD a-g, then gate 2.
- 2026-10-09 (gate 2): BUILD a-g done and committed (91587e1, clean tag). GATE 2 PASSED all checks (22 runs). Package: docs/GATE2_PACKAGE_2026-10-09.md. Also done: speed traces (scripts/make_speed_traces.py, mobility_urban_v10..v150.tcl), 485 S3 FPs explained (revoked controller's RSUs), 178 FlowMods = 1/s synthetic probes. NOT done: LSTM relabel/retrain, 2b, 2d, 2e, 2f, 2i, Hydra dwell window, Manhattan. No rerun started; waiting for supervisor.
- 2026-10-09 (plan 3): Gate 2 accepted. Plan received (see section above): commit incl. LSTM label switch + 2b/2d/2e/2f/2i + M4 two counts + batch assertions; calibration on validation seeds; LSTM collect/train; corrected run count; reruns PHANTOM -> VANGUARD-HF -> Hydra -> NEXUS.
- 2026-10-09 (plan 3 progress): Commit 3683114 (LSTM ev_label + preprocessor, M4 two counts, UCR per paper, idle-host M7 constants, series file, node cap, batch assertions) + ada087a (calibration series). 15 s smoke passes incl. TAP/eFADE TP+FN equality (221=221, 166=166) and N=220/300/400 (needs --mobility_trace_file=mobility_urban_scale400.tcl; nv300/nv400 files are stubs). FINDING: simulated latency never contained wall-clock crypto time (same run idle vs under load: latency, PDR, TP/FP bit-identical; t_batch 1.07 vs 1.95 ms); the 17 vs 28 ms gap is crypto-off (Exp 2) vs crypto-on (Exp 3). --crypto_sim_delay NOT implemented (would flip the retry logic and TAP's 1 us claimed-timestamp test). FINDING (M4): full A3 closed loop: the 16 uncontained attackers ARE the revoked controller's RSUs (attacks stopped early); AB8/AB9/AB12 quarantine all 32; AB7 ablated: 16 stopped by revocation, 16 never. Speed traces: share still moving at 150 s: v130 42 %, v150 30 % (others about 55 %), docs/speed_trace_moving_share.csv. Calibration: U_thresh 0.37 (MCC 0.873 at FPR 0.85 %; the old 0.20 gives 3.3 %); S1 suppression ON removes all benign S1 alarms (benign LRAD FPR 9.2 % -> 1.0 % at U 0.37), A1 DR 93.4 -> 91.9 %.
- 2026-10-09 (reply 3): S1 ON chosen; M7 constants accepted (no injection); HF ablations AB1-AB12 on S5-S8; problem: ~60 benign quarantines unexplained -> breakdown + T_min sweep before freezing; then freeze/verify on seed 2; LSTM seeds 6-8 train / 2,3 val; N sweep 100,160,220,280,340,400 from nested subsets.
- 2026-10-09 (night 2 progress): tag 8ec2e6d (S1 suppression reads the tracker + LSTM input, trust-decrement attribution, M6 two columns, cfg header); 83fa3c7 (--aux_logs=0; the disk filled and killed the first T_min batch); FROZEN 6d4ddd4 (U_thresh 0.37, S1 ON, T_min 0.30, TAP 5.623 ms, SFTO 0.59 provisional). Quarantine breakdown: 100 % of benign quarantines (vehicles) come from the S4 attribution path. T_min: 0.3 is the only value <= 5 % honest quarantined (2.2 %). The 128 missing node-cycles = A3 cycle 179 (loop stops at simTime-1); runs now use simTime 181. Verification 311/313 pass; the 2 fails = AB7 'never contained > 0' (revocation contains all). FINDING: closed-loop A3 quarantines 28.9 % (full) / 46 % (AB8/9/12) of honest nodes (S4 attribution cascade). Speed-trace assertion fails per time point (31/7.5/7.0 points), passes on window mean (4.2). N sweep trace built. LSTM split 6-8 / 2,3 / 1; collection of 78 runs running. Package: docs/FREEZE_PACKAGE_2026-10-09.md.
- 2026-10-09 (LSTM): collection of 78 runs done; preprocess (train 4,800 / val 80,000 / test 40,000 windows); 3 trainings overall MCC 0.610 +/- 0.001; LSTM_HC_THETA 386.744; LRAD full benign rate with LSTM 0.978 % per node-cycle (all S4, LSTM adds none); TAP 5.623 ms / SFTO 0.59 re-matched = unchanged. FINAL FROZEN TAG a52e9fa (+ model artifacts 8fffe6b). In-sim the LSTM fires only on A1 (DR 89.2->92.9 %); zero alarms on A3, A5, A8. Next (waiting on the supervisor): approval to start the reruns, decisions on AB7 assertion, speed assertion, S4-attribution cascade, LSTM operating point for HF.
- 2026-10-10: Package accepted. Start reruns after: fix 3 (S4 attribution only above benign p99 and never an already-blocked vehicle; closed-loop A3/A4 seeds 2,3 <= 5 % honest quarantined), fix 4 (classification head, per-RSU benign quantile alpha 0.01 floor 0.05; attacks A1-A8 p20/40/60 seeds 6-8; head vs bar by pooled MCC on seeds 2,3; re-match TAP/SFTO; retag), smoke = one full 181 s run per paper. Delete 149 GB old logs. Audit pages a-d per paper. Manhattan extract: tell when ready.

### 2026-10-10 (later): Fix 4 decided, rebuilt as 29b8e87
- Attack windows A1-A8 at p 20/40/60 on seeds 6-8 collected (72 runs, detection only); preprocessor rebuilt (240,000 windows, 30.4% positive; train 6-8 / val 2,3 / test 1).
- `train_cls_event.py`: encoder frozen, `fc_cls` trained on event/state labels, per-RSU benign quantile theta (alpha 0.01, floor 0.05).
  Pooled MCC (A1, A2, A5-A8 + benign), val seeds 2,3: **head 0.429** (DR 0.266, FPR 0.0087) vs **bar 0.272** (DR 0.101, FPR 0.0012) vs recon-only 0.347. Test seed 1: head 0.435, bar 0.287. Head kept.
  The head is weak on A1, A5, A7 (per-attack val MCC 0.36 / 0.24 / 0.26) and strong on A3 (0.97) and A4 (0.72). Reported as is.
- `enable_lstm_cls` now defaults to true; `rerun_lib.LSTM_FLAGS` passes it; weights exported (`lstm_weights_cpp.bin`, recon-only copy kept).
- Solver call retries once in C++ before stopping the run. Witness alarm moved to the quorum crossing. Commit 29b8e87, binary verified to carry the tag.
- Running now: TAP/SFTO re-match to the head's benign alarm rate (seeds 2,3). Next: apply re-match, retag, smokes, PHANTOM reruns.

### 2026-10-10 (evening): re-match done, tag 24dff13, PHANTOM smoke passed
- **Bug found and fixed (6b3d481):** LSTM and R_anom alarms were logged only while an attack variant was active, so benign runs never recorded their false alarms. The first re-match (LRAD 0.978%, S4 only) was therefore too low. After the fix, on seeds 2,3: LRAD benign false-alarm rate 1.0995% per RSU node-cycle (S4 0.978%, LSTM head 0.122%); 0 benign quarantines.
- Re-match: TAP margin stays 5.623 ms (0.990%); **SFTO theta 0.59 -> 0.56** (1.0995%). Commit 24dff13; binary verified to carry the tag.
- PHANTOM smoke (A1 p40 seed 1, detection only, 181 s, tag 24dff13): rc 0, 181 series rows, event log complete to cycle 181, no solver errors. M1 0.730, DR 0.982, FPR 0.049 (FPs: S1 301, LSTM 123 cycles). Note: 52 honest nodes appear in `quarantined_false` even with enforcement 0; to be explained on the audit page (item d) together with TAP's 92.
- VANGUARD-HF, Hydra, NEXUS have no runner yet (`rerun_vanguard/hydra/nexus.py`), so their smokes are not done; Hydra and NEXUS also wait for the Manhattan extract. Rerun launch is therefore not started.

### 2026-10-10 (night): honest-quarantine audit finding; PHANTOM rerun launched on 9953b68
- **Why 52 honest nodes appear quarantined in a detection-only run:** the trust state still moves with enforcement 0 (no action, but SC.Quarantine is set). Decrements by cause on the honest ones: batch check and hop proof, not S4.
  1. **Batch (paper deviation, fixed):** one failed signature failed the whole 50 ms batch for every sender in it. Paper `eq:batch_fallback` falls back to individual verification and names the forger. Now `--batch_fallback=1` (default): only senders whose own signature failed are charged. A1 s2 batch-caused decrements 43 -> 2; M1/DR/FPR identical.
  2. **Hop proof (code quirk, NOT changed):** the BTMM site inside D_RSU (`lrad.h`) reads the record's `stark_hop_ok`, default false, and charges the sender whenever any detector raises D_RSU. This inflates honest quarantines in detection-only runs (A1 36, A2 59, A5 93, A6 85) but is also what contains A4 attackers. `--btmm_intended_only=1` removes it: honest quarantines ~0, but closed-loop A4 containment falls 26/44, 24/45 -> 0, and A2 92 -> 77 (s2), 91 -> 81 (s3). Supervisor rule (attackers must stay contained) -> kept OFF. A proper explicit D_RSU->penalty mechanism is a decision for the supervisor.
  - Closed loop, tag 9953b68, seeds 2,3: honest quarantined 0.0-0.6% on A1-A4.
  - Reporting rule: quote honest-quarantine counts from closed-loop runs only; detection-only quarantine state is not an action.
- Scripts: `run_bf_test.py`, `run_bio_test.py`, `run_bio_cl.py`, `bf_analysis.py`, `cl_analysis.py` (results in the analysis outputs above, 32 DO + 16 CL sims).
- PHANTOM rerun launched: 486 jobs, 12 workers, tag 9953b68, log `logs/rerun_phantom.log`.

### 2026-10-10 (audit, in parallel with the PHANTOM rerun)
- **(d) TAP's 92 honest nodes (34.85 %) in a benign run, one line:** TAP puts a node on the Controller Defaulter List on the FIRST packet whose |v - PPAT| exceeds the margin (`tap_report_to_controller`, no evidence accumulation), so even a ~1 % per-packet exceedance rate over 180 s of traffic through each node blacklists about a third of them; MOBIGUARD needs repeated trust decrements to cross T_min 0.30. This is TAP as specified; margin matched to LRAD's benign rate, not tuned to win.
- **(a) S5-S8 scored against the accused node, not the observer: CONFIRMED CORRECT.** Every S5-S8 raw decision is emitted with `prev_sender` (the suspect), mapped to its covering RSU; R_anom with the RSU whose counter fired (paper eq:feat_ranom is per RSU r).
  The 9-17 % A5-A8 false alarms are NOT a wrong-node error: 97-100 % of the R_anom false-alarm node-cycles sit on nodes that attack in that run (574-1115 of ~720-1217 within 10 cycles of an action; 0-25 on never-attacking nodes). Cause: the scorer's per-cycle ACTION label vs a windowed alarm.
  **Paper vs code difference found:** VANGUARD-HF paper says hidden-forwarding truth is "latched from a node's first attack action until quarantine"; the scorer used per-cycle action. Paper version built (`hf_label`), run on seeds 2,3, A5-A8 p40 detection-only (witness excluded):
  | | A5 | A6 | A7 | A8 | pooled mean M1 |
  | per-action (old) s2/s3 | .254/.284 | .626/.585 | .236/.271 | .585/.551 | 0.424 |
  | latched to end of run (paper) s2/s3 | .460/.520 | .547/.586 | .445/.549 | .459/.501 | 0.508 |
  FPR falls to 0.0-1.3 % (A6 0.000/0.004, A8 0.007/0.001). Paper version is the better pooled and ties go to the paper -> KEPT: `event_scorer.py` default `hf_label=auto` = latched to end in detection-only (quarantine is only a trust state there and the node keeps attacking), latched until quarantine in closed loop. Scoring-only change, no simulator retag; must be applied to every HF number reported and the already-collected HF runs re-scored.
  Note "latched until quarantine" is not usable in detection-only runs: the trust state quarantines the attacker at its first action, so the label collapses to 1-3 cycles (M1 about 0).
- **(b) witness:** code default f=2, W=11 s vs paper f=1, W=10 s vs AB6 off: runs in progress (A7/A8, seeds 2,3, 12 sims).
- **(b) witness, seeds 2,3, A7/A8 p40 detection-only, M1 with the witness quorum alarm in the score** (code f=2 W=11 s / paper f=1 W=10 s / AB6 off):
  A7 s2 .443 / .448 / .445; A7 s3 .647 / .649 / .549; A8 s2 .495 / .506 / .459; A8 s3 .538 / .552 / .501.
  Paper (f=1, W=10 s) is >= code on all four points, ties to the paper -> KEPT. Both papers state f=1, W=10 s.
  **AB6 is wired**: it appeared inert only because the scorer excluded witness alarms from the S7/S8 score. With them counted (now the default for A7/A8 in `event_scorer.py`), AB6 off lowers M1 by 0.003 (A7 s2), 0.100 (A7 s3), 0.047 (A8 s2), 0.051 (A8 s3). The 2f+1 alarm is raised at the quorum crossing and counted once per node-cycle.
  **PHANTOM unaffected, verified:** A1-A4 closed loop seeds 2,3 with f=1/W=10 vs the code default give identical containment and honest-quarantine counts in all 8 pairs (witness NFA path never changes a decision there). So the running PHANTOM rerun (tag 9953b68) stays valid; no retag for PHANTOM.
  How applied: VANGUARD-HF runs pass `--witness_f=1 --witness_window=10` explicitly (runtime flags, no rebuild now). The C++ default flips to f=1/W=10 at the next rebuild after PHANTOM finishes, which retags only the other papers.

### 2026-10-10 (evening): VANGUARD-HF runner, smoke passed, rerun launched; audit (c) first pass
- `scripts/rerun_vanguard.py`: 627 jobs (404 DO, 223 CL; arms: LRAD full, adapted eFADE DO-only, AB1/AB4/AB6/AB7/AB8/AB9/AB10/AB11/AB12). Exp1 p{20..100} x intensity{25,50,100}%, Exp2 six speed traces, Exp3 nested N trace, Exp4 targeting axis only (d_div axis has no knob: "not built"), Exp5 own runs. Witness runs with explicit `--witness_f=1 --witness_window=10`, so **no rebuild: all papers stay on tag 9953b68.** Manifest `docs/vanguard_hf/vanguard_manifest.json`.
- **Smoke (full 181 s, A7 p40 seed 1, DO, 9953b68): PASS.** rc 0, 181 series rows, no solver error/traceback; M1 0.407, DR 0.509, FPR 0.135, honest-quarantine state 112 (detection-only trust state, not an action).
- Launched `rerun_vanguard.py --run --commit 9953b68 --workers 8` alongside PHANTOM (12 workers; load guard 28; I am the only user on the host). Watchers: `scripts/watch_rerun.sh` (PHANTOM), `scripts/watch_vanguard.sh`.
- **Audit (c), first pass:** eleven features present in the order of eq:lstm_input with log1p on D_div/A_tp/R_anom; per-RSU N_div (`lstm_ddiv_atp_per_rsu` = true) as eq:feat_ddiv. DIFFERENCE: when an RSU relayed no flow-0 traffic in the cycle N_div (and A_tp) rest at 1.0, the paper's count would be 0; the model was trained that way, leaving it (changing it means retraining). Rule windows S6 30 s, S7 10 s as written. OPEN: "contained nodes no longer accused" - S5-S8 do not test whether prev_sender is already blocked; to be measured on the HF closed-loop runs (alarms on a node after its quarantine cycle). NEXUS N3 and Hydra items wait for those runners.

### 2026-10-10 (17:00): PHANTOM Exp 2 failures at v10/v40, fixed and re-run
- Progress check found **24 PHANTOM jobs with rc=2** (all of Exp 2 at 10 and 40 km/h; v70+ were fine). My watcher had exited silently at 110 jobs because it was a plain nohup job (no notification); replaced by a tracked watcher that alerts on any non-zero rc, low disk, or launcher exit.
- Cause: `optimization_lifetime.py` raised an error when **no node pair reached the optimiser** in a call (`inactive=65400 out_of_range=3920 stationary=112` at t=1.03 s: with the looped slow/parked traces nobody active is in range that early). That guard was mine (to make sure Gurobi cannot be skipped silently); a call with nothing to optimise is legitimate. Changed to a note; the count is still written per call to `solver_pairs<tag>.csv`, and `solver_used<tag>.txt` still records the Gurobi licence/version check. Commit 8a00d27 (script only; binary stays 9953b68).
- The 24 failed jobs were re-run (`scripts/rerun_failed.py phantom 9953b68 4`); the rest of the queue picks up the fixed script. VANGUARD e2 (later in its queue) will use it too.
- Caveat to state in the write-up: the solver script changed after the binary tag for this one condition (zero-pair call); every other call is byte-identical in behaviour.
- 2026-10-10 17:50: disk fell 158 -> 131 GB in 3 h; cause was NOT results (0.7 GB) but the launchers' per-job stdout logs (`logs/rerun/*.log`, 60-130 MB each, 22 GB for 379 jobs). Finished logs are now gzipped (10x, 18 GB freed) by `scripts/gzip_finished_logs.sh` every 10 min while a launcher is alive. Projected need for the remaining ~730 jobs is then a few GB.
- 17:45 status: PHANTOM 283/486, VANGUARD-HF 73/627, no failed jobs (the 24 Exp 2 v10/v40 jobs re-ran clean).

### 2026-10-10 (20:15): PHANTOM rerun COMPLETE (486/486, tag 9953b68, rc 0 everywhere)
- Report `docs/phantom_exp23/rerun/phantom_report.md` (script `rerun_report.py phantom 9953b68`, explanations `docs/rerun/phantom_explanations.json`).
- **Two scoring bugs found by the report and fixed (scoring only, no simulator change):** (1) the LRAD "full" arm's M1 in A3/A4 detection-only contained SFTO's alarms (SFTO rides in that run), so LRAD M1 was understated and AB1 appeared to beat it; MOBIGUARD's own score now excludes TAP/SFTO/eFADE alarm bits, baselines are scored on their own bit. (2) assertion R5 compared the `lstm_model` fingerprint on baseline arms that load no model; R4 ab8 read a column that does not exist for A1.
- (i) failed assertions: **40 of 6089** (was 124): all "same TP+FN" between TAP/AB1 and full (A1/A2), mean |diff| 4.5 %, max 18.7 %. Inferred cause: OBU escalation traffic in the full arm (5,617 messages at A1 p40) perturbs the run; NOT isolated by a controlled run. Both counts must be quoted with any TAP-vs-full M1.
- (ii) ablated beats full beyond CI: **7 points, all AB1** (A1 p20/40/60/80/100: +0.11 to +0.23 M1; A3 p20/p80: +0.017/+0.019). OBU pre-filter's S1 adds 301 false-alarm node-cycles at A1 p40 (FP 404 vs 5) for DR 0.98 vs 0.91. Reported as found, no tuning. Also p40 = p60 identical (controller ladder, known).
- (iii) series flatter than CI: none.
- Detection-only honest-quarantine counts are trust STATE (see 17:00 note); quote closed-loop only.

### 2026-10-10 (night): supervisor asked for a full verification of the experiments against the 4-paper instructions
- Written: `docs/EXPERIMENT_VERIFICATION_2026-10-10.md` (spec vs runner vs simulator, per experiment and per ablation, with evidence).
- **Wrong or deviating (need a change):** VANGUARD AB4 uses a vacuous pass instead of the direct policy lookup (40 jobs rerun); AB7 freezes trust instead of suppressing only quarantine; AB1 and AB10 lack closed-loop twins for M4/M6/M11; VANGUARD Exp 4 has no d_div knob and 4 instead of 6 points.
- **Missing:** Lightweight configuration for PHANTOM and VANGUARD-HF; offline AB2/AB3/AB5; AB13; Hydra and NEXUS (joint-attack mode, compromise/mobility switches, dwell window, Manhattan).
- **Data flags:** PDR non-monotone in N (N=340 low, also benign); eFADE decisions 1-11 per run; A7 witness alarms on never-acting RSUs.
- Verified OK: TCAM timeouts 9-22 s, slow regime 3.2-40 pps, per-RSU non-parametric 99th-percentile threshold, Exp 1/2/3/4/5 design for PHANTOM, AB4 (pi_delay), AB6, AB8, AB9, AB11, AB12.

### 2026-10-10 (23:10): VANGUARD-HF rerun complete 627/627 (tag 9953b68); report found a real bug in A5/A6 closed loop
- Report `docs/vanguard_hf/vanguard_report_raw.md`: 225 of 7883 assertions fail: 116 R3 (same positives, eFADE/ablation arms), **101 R8 (honest controller 0 revoked)**, 8 R4 (AB12 UFCR 100 vs 100); ablated beats full: 4 points (AB1 A7 p20/p80 +0.04/+0.06; **AB6 A7 p20/p40 +0.20/+0.04**, the A7 witness alarms on never-acting RSUs); flat series: none.
- **R8 root cause (code vs paper):** in the active-HF eavesdropper path (A5/A6) `routing.cc` penalised the controller of the malicious RSU for EVERY fabricated copy (`ctrl_trust_update_negative`), so one malicious RSU revoked an honest controller about 0.2 s after attack onset (A5 55/59 CL runs, A6 46/46). Paper eq:ctrl_trust_update: penalty only on >= f+1 independent RSUs' evidence ("a single compromised RSU cannot unilaterally revoke a controller"), which the per-cycle controller block already implements. Fixed behind `--hf_ctrl_penalty_per_copy` (default 0 = paper). Commit 39f3057.
- Seeds 2,3, A5/A6, CL, p40, old vs paper: honest controller revoked [0] -> []; failover events 1 -> 0; attackers acted/quarantined identical (A5 s2: 4 / 95; A6 s2: 25 / 155); the 16 revocations by failover disappear; M1 unchanged. Paper version kept (better; ties to the paper).
- Re-running the 105 A5/A6 closed-loop VANGUARD jobs on 39f3057 (`rerun_subset.py vanguard 39f3057 24 --attacks 5,6 --modes cl`). All other VANGUARD arms stay on 9953b68 (the changed line is only reached by active HF); the report accepts both tags with this note.
- **Open finding in the same runs:** closed-loop honest quarantines in A5/A6 are 69-87 nodes (mostly honest vehicles, dominant cause hop-proof penalty from the D_RSU BTMM site, then batch, witness): 27-35 % of vehicles, against 0-0.6 % in PHANTOM A1-A4. Same mechanism as the 17:00 note; `--btmm_intended_only=1` lowers it but also lowers A6 attacker containment (94 -> 43 of 106 in detection-only). Needs the supervisor's decision; not changed.

### 2026-10-11 (01:20): VANGUARD-HF rerun complete and re-reported
- The 105 A5/A6 closed-loop jobs re-ran clean on 39f3057 (rc 0, tag verified). Report (accepted tags 9953b68 and 39f3057, `docs/vanguard_hf/vanguard_report.md`): **124 of 7883 assertions fail (was 225); R8 honest-controller-revoked: 0 (was 101).**
- Remaining: 116 R3 (same positives, inferred cause as PHANTOM) and 8 R4 (AB12 UFCR 100 vs 100). **R4 root cause:** the HF control-plane variants A5/A7 never mark a controller compromised (CTRLC = 0 for all controllers at every p), so AB8-AB12 have nothing to act on for S5/S7; PHANTOM A1/A3 set the ladder (1/2/3/4 controllers at p<33/>=33/>=66/100). Needs the supervisor's ruling on the HF attack model, not a threshold.
- Ablated beats full: 4 points (AB1 A7 p20/p80, AB6 A7 p20/p40), all from the A7 witness alarms on never-acting RSUs. Flat series: none.

### 2026-10-11 (01:30): VANGUARD-HF subset rerun on 39f3057 complete; final report
- 105/105 A5/A6 closed-loop jobs re-run clean on 39f3057 (rc 0, header commit 39f3057). A5 p40: 0 failover events, 6 contained by quarantine, 0 uncontained; A6 p40: 0 failover events, 20 contained, 0 uncontained. Honest controller no longer revoked.
- `rerun_report.py vanguard 9953b68,39f3057` (two tags accepted together, documented): **124 of 7883 assertions fail (was 229)**: R8 101 -> 0, R1 commit check passes. Remaining: 116 R3 same-positives (eFADE and ablation arms; same cause as PHANTOM: arms differ in OBU/witness traffic) and 8 R4 AB12 UFCR 100 vs 100 (A5/A7 never mark a controller compromised, so AB12 has nothing to legitimise: a property of the attack model, not a wiring fault). 0 OPEN items.
- Ablated beats full beyond CI: 4 points (AB1 A7 p20/p80 +0.04/+0.06; AB6 A7 p20/p40 +0.20/+0.04, explained by witness alarms on never-acting RSUs). Flat series: none.
- Still open for the supervisor: closed-loop honest quarantines in A5/A6 (27-35 % of vehicles) via the hop-proof penalty at the D_RSU BTMM site; Verification doc items (AB4 substitute, AB7 semantics, AB1/AB10 CL twins, Exp 4 d_div, Lightweight config, offline AB2/3/5, AB13).

### 2026-10-11 (04:30): supervisor reply "use 60 %, rerun AB4 and AB7, apply the recommended fixes and check again"
- Exp 2 default penetration **60 %** (Exp 3 and Exp 5 stay at the paper's 40 %). Both Exp 2 blocks rerun.
- **Simulator changes (commits 84b8b37, ca177e8, 49ada58), each only active under its own flag, so every finished run stays valid:**
  1. `--ab4_hop_direct=1`: AB4 (VANGUARD-HF) substitute = direct next-hop policy lookup, same binary signal in the same place, no proof cost, next hop exposed and counted (new CSV column `m10_next_hop_exposed`). Check run A5 p40 DO: identical M1/DR/FPR/TP+FN/trust to the full arm, 170,501 exposures. The old `--enable_stark_hop=0` removed the signal (S5 fired 0 times) and is no longer used.
  2. AB7 (`--enable_quarantine=0`): trust keeps updating and is logged exactly as in the full system, only the quarantine decision is suppressed. Check run A1 p40: M1 0.729 identical, 1,114 trust-update rows identical, quarantine state 63 -> 0.
  3. `--lightweight_mode=1`: OBU engine (S1, S2-partial with HMAC) only; no ML-DSA signature, STARK, LSTM, witness, endorsement, failover, quarantine; S3-S8 produce no output. Check runs p40: A1 M1 0.394 (S1 4,434 alarms), A2 0.689, A3 0.122, A4 0.290, A5 and A7 0.000 (no detection by construction). OBU S2-partial is logged as the S2 alarm only in this mode.
  4. `--hf_copy_div=f`: copy destination divergence d_div/d_max (0 nearest to the authorized hop, 1 farthest, -1 original). Check run A5: copy destinations change (RSU 203: vehicle 51 vs 169). Only forwarders with at least two reachable candidates are affected.
- **Runner changes:** AB1 and AB10 closed-loop twins (M4, M6, M11); Exp 2 at p60; VANGUARD Exp 4 six AOEI points 0.10-1.0 by piecewise-linear interpolation of the four anchors (ratio, d_div): (0.05, 0.98), (0.118, 0.764), (0.226, 0.548), (0.53, 0.332), (0.82, 0.144), (1.0, 0); Lightweight arm for every Exp 1-5 detection-only run.
- **Launched** (tag 49ada58, `scripts/rerun_changed.py`): PHANTOM 261 jobs, VANGUARD-HF 409 jobs (AB4 40, AB7 80, AB1/AB10 CL 36, light 149, Exp 2 90 attack runs, Exp 4 72). 720 stale old-Exp-4 files and the old AB4 files deleted. Watcher `scripts/watch_changed.sh`.
- Open: AB2/AB3/AB5 offline retrains (existing scripts evaluate the reconstruction path, the final detector is the head; need to be ported), AB13 calibration and traces, eFADE adaptation (path is configured once from the greedy delta path and never refreshed, so it monitors few of the nodes the attackers use: 1-11 decisions per run), N=340 delivery-ratio dip, A7 witness alarms on never-acting RSUs, Hydra and NEXUS.
- 2026-10-11 (05:00): **Manhattan extract READY** (`docs/nexus/MANHATTAN_TRACE_2026-10-11.md`): real OSM (Overpass), Midtown 2.0 x 2.0 km, 400 nested vehicles, smoke run passed. Caveat: the LA-frozen head gives FPR 0.168 on it (LA 0.050) -> recalibrate on Manhattan benign data or report as a generalisation result (supervisor decision).
- **AB13 calibrated**: static S1 cutoff = median of S1's own computed threshold on a benign 60 km/h run = 24.578 ms (84,999 samples; p5 12.4, p95 36.7). 18 detection-only jobs (speeds 10/60/140 x delays 18/21/25 ms x adaptive/static) running on 49ada58. Traces v60 and v140 generated (note: regenerating traces while jobs run is unsafe; `make_traces.py` also rewrote the identical N400 trace).
- **Joint mode (Hydra, NEXUS) NOT built.** Groundwork exists (`variant_active()` mask, detectors guard through it), but attack injection, labels, the per-variant matrices and the TCAM/HF setup remain single-variant (about 220 `active_attack_variant` uses). Needs a design decision, see the message to the supervisor.
- Reruns on 49ada58: 48 of 688 done at 05:00, no failures, ETA about 09:15.
- 2026-10-11 (08:00): second verification pass against the pasted four-paper instructions: `docs/EXPERIMENT_VERIFICATION_v2_2026-10-11.md`. New findings: (1) local forwarding suspension (HOLD_FORWARD) is off in every run, so AB1 and Lightweight miss it; (2) VANGUARD A5/A7 never compromise a controller, so AB8-AB12 are inert there; (3) AB13 has 3 speeds against the instruction's 6; (4) eFADE path never refreshed. Mechanism evidence table for AB7-AB12 on PHANTOM closed loop p60 included.

### 2026-10-11 (09:05): deviation corrections, checks on seeds 2 and 3 (tag 37e3589), Hydra/NEXUS built
- **Joint mode correction:** the binding 2026-10-08 supervisor instruction cancelled the joint 8-variant mode (separate runs, pooled). My earlier "joint mode not built, blocks Hydra/NEXUS" was wrong; Hydra and NEXUS use the pooled design (`rerun_hydra.py` 164 jobs, `rerun_nexus.py` 591 jobs, `hydra_report.py`, `nexus_report.py`). If the restated NEXUS text ("simultaneously active") is meant literally the supervisor must say so.
- **HF control-plane controller model:** `--ab_compromise_model=1` now on every arm of A5/A7 (full and ablations). Check: A5/A7 detection-only, seeds 2,3, model on vs off: TP, FP, FN, TN identical in all 4 pairs, so detection-only full arms are unchanged; closed-loop A5/A7 arms and the AB8-AB12 arms are re-run (rerun_corrections.py).
- **eFADE path refresh** (`--fade_refresh_path`, FADE rules on the current path): seeds 2,3, A5-A8: mean M1 0.032 (path fixed as run) vs 0.003 (refreshed); decisions 0-28 vs 0-4. Paper-faithful version is worse -> baseline kept as run (rule: keep the better). eFADE barely detects in this simulator in either form (disclose).
- **Local forwarding suspension (HOLD_FORWARD, `--enable_local_quarantine`)**, seeds 2,3, A1/A2 p40 detection-only + closed loop: full arm M1 0.683/0.678 (A1), 0.811/0.766 (A2) off vs 0.675/0.648 (A1), 0.806/0.769 (A2) on: mean 0.735 vs 0.725; DR +0.01 to +0.02; PDR within +-2 points; latency within +-1 ms; AB1 arm identical (no OBU decision, no hold). Effect small; flag stays off in the frozen runs, decision for the supervisor (turning it on is a full rerun).
- **Manhattan**: v10 and v140 traces (time-scaled; mean moving 10.8 and 135.5 km/h; p95 18 / 211, max 37 / 513 km/h: extremes come from time scaling, disclose); head thresholds recalibrated on benign Manhattan seeds 2,3 (`lstm_pipeline/cls_theta_manhattan.json`, median 0.339); feature p99 for the No-LSTM arm (`lstm_pipeline/feature_p99.json`).
- Report status (mixed tags 9953b68, 39f3057, 49ada58): PHANTOM 40 of 8,375 assertions fail, all explained; AB13 first three speeds: adaptive better at 10 km/h (DR 0.745 vs 0.392 at 18 ms), equal at 60, mixed at 140.
- Correction reruns launched by `scripts/pipeline_after_rerun.sh` at 09:03 (VANGUARD A5/A7 arms with the controller model, p0 and p20 ablation points, AB13 remaining five speeds).
- 2026-10-11 (11:15): **Audit (c) "contained nodes no longer accused": was NOT met.** Closed loop p40: rule alarms raised after the node's quarantine cycle A5 29, A6 38, A8 11 (on 8-19 nodes; A7 0). Fixed in two places: simulator (`ev_alarm_attributed`: MOBIGUARD alarms are not logged against a node, or the RSU a vehicle is attributed to, that is quarantine-blocked; baselines keep their own accounting; no effect in detection-only) and scorer (`event_scorer.py`: closed-loop alarms after the quarantine cycle are not scored), so already finished closed-loop runs need no rerun. Commit efb64cd; Hydra and NEXUS build and launch on it (`pipeline2_hydra_nexus.sh`).
- 2026-10-11 (11:45): **Reports after the correction reruns (all tags 9953b68, 39f3057, 49ada58, 37e3589):** PHANTOM 40 of 9,111 assertions fail, all explained, 0 open; ablated beats full: the same 7 AB1 points; flat series none. VANGUARD-HF 120 of 10,962 fail, 0 open (116 explained same-positive pairs incl. the new Exp 4; 4 AB12/AB9 checks below the compromise point were assertion defects, now only checked at p >= 33); ablated beats full: AB1 A7 p20/p80 and AB6 A7 p20/p40 (witness alarms on never-acting RSUs); flat series none.
- **Spec vs paper table (decision needed):** the instruction says controller compromise starts at p >= 33 %; the paper's simulation table and the A1/A3 ladder compromise ONE controller below 33 % (1/2/3/4 at <33, >=33, >=66, 100). The AB9/AB10/AB12 substitutes are gated at p >= 33 (`ab_cap_active`), so at p = 20 they equal the full arm while one controller is already compromised in the full arm. Followed the instruction; stated here.
- 2026-10-11 (13:00): **Hydra/NEXUS launched 11:37 on af57ce3** (smokes passed: Hydra A8 p40 both rc 0; NEXUS A7 p40 Manhattan rc 0, M1 0.680, DR 0.906, FPR 0.213 with witness in the A7 score). 
  - **Disk:** logs/rerun grew to 71 GB because the log compressor did not recognise the Hydra/NEXUS/correction launchers; pattern fixed, 1,150 logs compressing.
  - **Hydra metric corrected before use:** the destination breach rate must NOT use the eavesdrop counter (it counts ambient overhearing: 1,564 distinct packets against 105 copies sent in the A6 low-speed run). Now copies sent / distinct packets observed (capped at 1); deadline variants use TVR.
  - **First Hydra reading (p20/60/100, no defence):** data-plane variants rise with each mechanism as the letter predicts: A2 0.002/0.006/0.014 (neither) -> 0.020/0.057/0.105 (mobility) -> 0.090/0.271/0.509 (compromise); A6 0.031/0.090/0.148 -> 0.156/0.990/1.0 -> 0.318/1.0/1.0. Attack actions at A2 p40: 196 (neither) -> 1,529 (mobility) -> 7,722 (compromise). Pooled macro mean p20/60/100: neither 0.041/0.185/0.313, mobility 0.071/0.351/0.444 (compromise and both pending). Control-plane variants (A1, A3, A5, A7) do not depend on the compromise switch by construction; A1's TVR is lower on the 140 km/h trace than on the 10 km/h trace (trace effect, disclose).
- 2026-10-11 (13:45): **Hydra COMPLETE: 164 of 164, rc 0, tag af57ce3** (`docs/hydra/hydra_breach.csv`, `scripts/hydra_report.py`). Pooled macro breach rate (no defence), p = 20 / 40 / 60 / 80 / 100:
  neither 0.041 / 0.124 / 0.185 / 0.258 / 0.313; mobility only 0.071 / 0.224 / 0.351 / 0.397 / 0.444; compromise only 0.122 / 0.383 / 0.448 / 0.534 / 0.601; both 0.109 / 0.372 / 0.434 / 0.514 / 0.586.
  Ordering neither < mobility < compromise holds at every p (the letter's prediction). **"both" does NOT dominate compromise only** (0.01-0.02 lower): data-plane variants saturate at 1.0 (A6, A8 from p40) and the control-plane variants have lower breach on the 140 km/h trace (A1 TVR 0.125 vs 0.212 at p40: traffic differs between traces). The letter's "both dominates throughout" is not reproduced; report as found.
- 2026-10-11 (17:30): **NEXUS COMPLETE: 591 of 591, rc 0, tag af57ce3.** Report: 30 of 7,250 assertions fail (all "same TP+FN" pairs, explained), no layer arm beats Full. Tables `docs/nexus/nexus_n1.csv`, `nexus_n2.csv`, `nexus_n3.csv`. Full macro M1 0.594-0.725 (FPR 0.055-0.121); No-Crypto identical to Full (substitute keeps the signals, costs privacy: 31,985 timestamps + 141,749 next hops exposed); No-LSTM 0.50-0.62 (A6/A8 lose most); No-ZeroTrust M1 about equal but UFCR 100 -> 0, 179/179 FlowMods legitimised, failover 2 -> 0. TAP beats Full on A1 and A2, SFTO ties on A3 (rows sent in `PACKAGE_2026-10-11.md`).
- **All four papers are run.** Audit pages `docs/phantom_exp23/audit/AUDIT_PHANTOM.md`, `docs/vanguard_hf/AUDIT_VANGUARD_HF.md`, `docs/hydra/AUDIT_HYDRA.md`, `docs/nexus/AUDIT_NEXUS.md`; package `docs/PACKAGE_2026-10-11.md` (status, baseline-beats-us rows, NEXUS and Hydra tables, seven decisions). Open: offline AB2/AB3/AB5 port to the head; decisions 1-7 in the package.
- 2026-10-11 (18:10): **Offline AB2, AB3, AB5 DONE on the head** (`docs/AB_OFFLINE_2026-10-11.md`, 48 + 12 runs, 3 training seeds): federated 0.374 +- 0.010 vs centralised 0.360 +- 0.012 (4,800 raw windows leave the RSUs); zeroing pi_delay 0.377, pi_hop 0.371 (no measurable LSTM-input gain); BRFA-v2 M8 0.004-0.045 up to rho 0.25, FedAvg diverges at rho >= 0.10 (3 of 3 seeds). Hydra and NEXUS result figures are in `docs/hydra/figures` and `docs/nexus/figures` (`scripts/plot_hydra_nexus.py`).
- 2026-10-11 (19:00): **VANGUARD-HF has its own folder `docs/vanguard_hf/`** (tex, audit, manifest, reports, exp1-5 and ablation tables, figures, README, legacy 60 s outputs). Exp 4 AOEI 0.10 point re-run: the interpolation had extrapolated the targeting ratio to 0.05, which selected zero flows (no attack, M1 undefined); clamped at the specification's lowest level 0.10, now 49 / 404 / 51 / 273 actions for S5-S8, M1 0.46 / 0.55 / 0.52 / 0.59. Folder layout: `docs/hydra/`, `docs/nexus/`, `docs/vanguard_hf/`; PHANTOM stays in `docs/rerun/` and `docs/audit/`.
- 2026-10-11 (19:40): **PHANTOM keeps `docs/phantom_exp23/`**; everything that was outside is now inside it in sub-folders (`paper/`, `audit/`, `rerun/`, `older_figures/`, `older_results/`) plus `current_rerun/` with the rerun's tables and figures (`phantom_exp1-5.csv`, `phantom_ablations.csv`, `phantom_ab13.csv`, six figures). The paper's existing figure paths keep working through a graphicspath. First reading of the new tables: S1 TAP beats PHANTOM at every p (0.83-0.90 vs 0.68-0.80); S3 SFTO ties then collapses at p = 100; S4 PHANTOM 0.87-0.94 vs SFTO 0.72-0.74; AB13: mobility adjustment helps only at 10 km/h (18 and 21 ms), the static cutoff is equal or better at >= 130 km/h for 18 ms.

## Supervisor reply 2026-10-12 (BINDING; supersedes the decisions list of 2026-10-11): "Not a go yet", one root cause suspected
Open points named: TAP beats us on S1; AB1 and AB6 beat the full system; HF closed loop quarantines 27-35 % of vehicles; NEXUS FPR up to 17 %. Hypothesis: **under attack the blame lands on the node that saw or sent the packet, not on the node that did it** (evidence: our FPR 1 % benign but 5 % under A1, TAP stays at 1 %).

**ANSWERS**
1. Build the explicit D_RSU penalty on the ACCUSED node, not the packet sender. Pass: honest quarantined <= 5 % in closed loop A1-A8 on seeds 2,3, and containment in A2, A4, A6 no lower than today.
2. The paper's ladder (1, 2, 3, 4 controllers at <33, 33, 66, 100). Same attack in every arm. Remove the 33 % gate so AB9, AB10, AB12 act wherever a controller is compromised.
3. Turn local suspension ON, ties go to the paper. Same rebuild.
4. Yes: calibrate S1, U_thresh, TAP and SFTO on benign Manhattan seeds 2,3 with the same rules as LA (TAP and SFTO matched to LRAD's benign rate there). Seed 1 never decides.
5. Confirmed: separate runs, pooled. Remove "simultaneously active" from the text.
6. Hydra: publish as found with a per-variant table so saturated cells show. eFADE: first show it fires on a case it was built for, then publish as adapted FADE with the adaptation described; if it does not fire, fix the adaptation. Do not weaken any baseline.
7. Accept the offline ablations. Equal budgets in all arms, absolute level disclosed. AB3 is a tie (0.377 and 0.371 vs 0.374): report as a tie.

**FIXES, same rebuild**
a. S1/S2 false alarms (A1 p40: FP 404 vs 5 in AB1). List who was accused, who delayed, whether the RSU confirmed. The paper scores the RSU decision D_RSU after RSU.Confirm, credited to the node that delayed. Make the code do that.
b. A7/A8 witness alarms: credit the node that emitted the copy, not the RSU that logged it.
c. TAP and eFADE ride inside the full run like SFTO, so TP+FN match by construction. If that cannot be done, say why first.
d. UFCR is n/a for data-plane variants and uses the same variants in the full and ablated arms. At p = 100 there are no benign nodes: show DR only (removes the SFTO cell with FPR 1.0 and M1 0.0).
e. Two checks, send the answers: N = 340 benign PDR drops to 54 % between 71 % and 79 %; in HF Exp 1 and Exp 4 the intensity and AOEI lines barely move: send attack actions per setting; if they do not scale the knob is not wired.
f. HF and NEXUS tables: add the other metrics (HF: M3, M4, M6, M12; NEXUS: M4, M6, M7, M11) from the closed-loop runs.

**RERUN**: gate first, seeds 2 and 3: A1, A2, A4, A6, A7 at p20 and p40, detection only and closed loop. Pass: S1 false alarms close to AB1's; AB1 and AB6 not above full by more than 0.01; honest quarantined <= 5 %; containment held. Then tag once and relaunch PHANTOM, HF and NEXUS (Hydra stays). Do not touch TAP or SFTO. If one still beats us, send the row.

### Progress 2026-10-12 (attribution rebuild, tag c429c84, gate running)
- **Built (commit c429c84, one rebuild):** (1) RSU.Confirm accuses `ev.orig_prev_sender` (the node that sent the flagged packet), not the reporting vehicle; explicit D_RSU penalty on the accused (S2f -> TC_DELAY, S6-S8 -> TC_HOP); `--btmm_intended_only` default ON. (a) S1 is an escalation trigger only: the S1 alarm is scored against the accused sender once `--s1_confirm_k` (default 2 = f+1) DISTINCT reporting vehicles accuse it in one cycle; `S1C` diagnostic row (RSU : reporters : accused is attacker : accused has poisoned FlowMod). Legacy per-OBU scoring = `--s1_confirm_k=1`. (b) duplication alerts credit the node that EMITTED the copy (`g_hf_copy_emitter`, set at both copy-creation sites). (2) `ab_cap_active()` = p > 0 and the ladder (1,2,3,4 controllers at <33, 33, 66, 100) is applied to every variant; the runners pass `--ab_compromise_model=1` in every arm. (3) `enable_local_quarantine` default ON.
- **Not yet built (needs the same tag, after the gate):** (c) TAP and eFADE inside the full run; (4) Manhattan calibration of S1/U_thresh/TAP/SFTO on benign seeds 2,3; (6) eFADE adaptation (monitor traversed nodes) + a built-for case; (d) UFCR n/a for data-plane, DR only at p = 100; (f) extra metric columns.
- **Answer to check (e), HF attack actions per setting** (ACT events summed, detection-only full arm, seed 1; intensity at p = 40 / Exp 4 AOEI):
  A5 i25/i50/i100: 57 / 112 / 362; A6: 491 / 1,024 / 3,783; A7: 62 / 111 / 382; A8: 315 / 640 / 2,557. AOEI 0.10 / 0.28 / 0.46 / 0.64 / 0.82 / 1.0: A5 49 / 49 / 55 / 170 / 317 / 371; A6 404 / 413 / 484 / 1,788 / 3,159 / 3,696; A7 51 / 50 / 62 / 168 / 313 / 386; A8 273 / 241 / 299 / 1,185 / 2,322 / 2,686.
  So the knob IS wired and scales the action count 7-10x across the range, but the lowest three AOEI points are one plateau (the per-copy divisor floor) and the detection lines are flat because detection is per node and a node needs only a few actions: the number of attacking nodes seen (21-25 for A5/A7) barely changes. State this in the paper.
- **Answer to check (e), N = 340:** benign avg PDR 52 / 61 / 68 / 71 / **54** / 79 % for N = 100..400. `cur_PDR` takes values in steps of 10 % (50, 60, 80, 100): PDR is computed over a small set of flows per cycle, so one flow set (which node pairs the generator picks on the nested trace) moves it by several points. It is a property of the traffic generator on that trace, not of the defence (benign run, no attacker, same on LRAD and TAP). Proposed: report it as is, with the flow count, and not as a trend.
- Gate: `scripts/run_gate3.py c429c84 12`, 104 jobs (seeds 2,3; A1 A2 A4 A6 A7; p20/p40; DO+CL; full, AB1, AB6, TAP), `--ev_diag=1`; log `logs/gate3/`, manifest `docs/gate3/`.

### Gate round 1 (tag c429c84, seeds 2,3; 104 runs) 2026-10-12
- Honest vehicles quarantined in CL: A1/A2/A4 0-1 %; A6 1.5-6.5 % (2 of 4 cells > 5 %); A7 1-4.5 %. (Was 27-35 % for HF.) Containment (contained / attackers): A1 44-53 %, A2 59-71 %, A4 45-57 %, A6 39-69 %, A7 96-100 %.
- S1 false alarms: 0-2 per run (was 404 at A1 p40). **But FP stayed high in A1/A2 full (122-177) because 99 % of them are LSTM alarms** (AB1: 0-9): escalated evaluations ran lrad_rsu for every (unconfirmed) accused and credited the per-RSU LSTM flag to the accused. Result: AB1 above full in A1 (M1 0.90-0.94 vs 0.77-0.87), A6 p20 (+0.015, +0.023), A7 p20 s3 (+0.022).
- Fix in d1f8acd: the LSTM flag is not carried by escalated evaluations (the direct path already covers the packets that crossed the RSU). Honest A6 quarantines are all batch-fallback decrements (TC_BATCH x3); diagnostic row `BATCHF` added to find which honest signatures fail the batch. Round 2 = A1, A2, A6, A7, 88 jobs, same grid.

### Gate rounds 2-3 and the baseline-riding test (2026-10-12, tags d1f8acd, 1cc177d, 6f0eb05) -- NOT a go yet for HF; PHANTOM passes on seeds 2,3
- **Round 2 (d1f8acd)**: excluding the LSTM flag from escalated evaluations changed nothing. Cause found: the per-RSU LSTM signal was credited to whichever node forwarded through an anomalous RSU (and with the OBU on, escalation volume is one of the LSTM's own features, which is why AB1 looked clean).
- **Round 3 (1cc177d, `--lstm_corroborate`=1)**: an LSTM alarm is credited to a node only if a rule signature accused it within the window. Result, seeds 2,3, p20/p40 (`docs/gate3/GATE3_round3_1cc177d.md`):
  - A1 full M1 0.982-0.993 vs AB1 0.916-0.946 (full above in all 4 cells); FP 0-2, S1 false alarms 0-2 (was 404).
  - A2 full 0.920-0.961 vs AB1 0.435-0.508; FP 0-9, S1 FP 0-3. A4 full = AB1 within 0.004 in all 4 cells.
  - Honest vehicles quarantined, closed loop: A1/A2/A4 0-1 %.
  - A6: AB1 above full by 0.011-0.023 in 3 of 4 cells (full above by 0.020 in the fourth; mean AB1 - full = +0.008); AB6 above full by 0.013-0.015 in 2 cells. A7: AB1 above in 1 of 4 (0.019), full above by 0.036 in another.
  - A6 honest quarantined 6.5 / 4.5 / 5.5 / 1.5 % (seed 2 p20 and p40 over 5 %); A7 1.0-4.5 %. All are TC_BATCH decrements.
  - **Containment vs today (seed-1 runs at 9953b68/39f3057):** A2 59/75 % -> 59-71 %; A4 55/56 % -> 45-57 %; A6 81/80 % -> 39-69 %. A6 is clearly lower, A4 p20 slightly lower: the gate's containment condition is NOT met.
- **Open finding, batch verification**: signatures of HONEST signers fail the batch re-verification in every run (A1 116, A2 60, A6 335 honest vs 266 attacker records), with valid stored fields (`BATCHF` rows: signer is attacker 0/1, next hop, age 6-48 ms, sig_len 4627). Not yet explained (no state mutation between sign and verify found in the code). Those failures are the only source of honest A6/A7 quarantines. Proposed next: re-verify each failure outside the batch and log whether it passes, to separate a simulator artefact from a real decision.
- **Baselines riding inside the full run (6f0eb05, test on seed 2)**: `--enable_tap=1` with LRAD on and `--ride_baselines=1` (eFADE) leave MOBIGUARD unchanged (A1 p40 M1 0.993 and A2 p40 0.961, identical to the gate rows) and give TAP/eFADE the same TP+FN by construction (397 and 1,448; A5-A8 1,688 / 5,563 / 1,699 / 5,271). TAP in the same run: M1 0.857 (A1), 0.808 (A2) against 0.870 / 0.807 in its isolated run.
- **eFADE adaptation (`--fade_actual_path`, default on)**: judges the nodes that actually received or forwarded the flow in the epoch. Built-for case = data-plane duplication (A6, A8): fires, per-action DR 0.256 / 0.144, FPR 2 %, M1 0.365 / 0.198 (latched truth: DR 0.09 / 0.06, FPR 0). Control-plane copies (A5, A7) are not seen: 0 of 56-59 actions. Published as adapted FADE with this description, no tuning.
- Runners: `rerun_phantom.py` now runs TAP inside the A1/A2 full detection-only run (no separate TAP job; the tables read the TAP score from the full run by alarm bit); 645 jobs. NOT launched: HF gate not passed.

### 2026-10-12 (evening): gated build d8196c7 launched; Manhattan calibration done
- **Gate round 5 (d8196c7, seeds 2,3)** `docs/gate3/GATE3_round5_d8196c7.md`: PHANTOM passes (S1 FP 0-3, full >= AB1 on A1/A2/A4, honest quarantined 0 %, containment A1 78-81 / A2 58-72 / A4 48-59 %, none below today). HF: honest quarantined <= 4 % (was 27-35 %); AB1 above full by 0.011-0.023 in 3 of 8 A6/A7 cells (pooled A6 +0.008); A6 closed-loop containment 45-67 % vs 80 % before (that 80 % carried 78-91 honest quarantines per run).
- **Fixes that closed it:** (i) RSU.Confirm accuses the sender; S1 alarm after f+1 = 2 distinct reporters (`--s1_confirm_k`); (ii) LSTM alarm credited only to a node a rule signature accused in the window (`--lstm_corroborate`); (iii) stale-epoch records are not part of the batch: 32 DKG rotations in one A6 run re-keyed everyone and charged honest signers (all honest HF quarantines); (iv) explicit D_RSU penalty on the accused for S2f/S6/S7/S8 (`--explicit_drsu_penalty`); (v) witness alerts credit the copy emitter; (vi) TAP riding in a full run logs `TAPQ` not `QUA`.
- **Final runs launched at d8196c7:** PHANTOM 645 jobs (TAP inside the A1/A2 full DO run), then VANGUARD-HF 719 jobs (eFADE inside the full DO run), then NEXUS 525 jobs; 20 workers (i9-14900K, 24 cores / 32 threads, ~850 MB per sim). Chain: `scripts/restart_chain_wide.sh`, `scripts/nexus_after_vanguard.sh`; watcher `scripts/watch_final.sh`.
- **Manhattan calibration** (`docs/calibration_manhattan/`, benign + attack seeds 2,3, same rules as LA): S1 jitter suppression OFF gives 4.3 % S1 alarms per node-cycle on benign (744 alarm node-cycles), ON gives 0 -> ON. U_thresh by best MCC at FPR <= 1 %: **0.13** (LA 0.37; 0.20 gives MCC 0.909 vs 0.925). SFTO theta matched to LRAD's benign rate (1.08 % per node-cycle): **0.2** (LA 0.56; at its default 0.9 it never fires, max achievable FPR 0.596). TAP margin: the grid point 5.623 ms again matches (FPR 0.93 %), unchanged. eFADE has no knob (benign FPR 0). NEXUS runner passes `--tcam_util_thresh=0.13 --sfto_theta=0.2 --tap_margin=0.0056234`.
- **Report changes still to do after the runs:** UFCR n/a for data-plane variants and DR only at p = 100; M3, M4, M6, M12 (HF) and M4, M6, M7, M11 (NEXUS) columns; Hydra per-variant table; tables read TAP/eFADE from the full run by alarm bit (done in `phantom_report_tables.py`, `vanguard_report_tables.py`, `nexus_report.py`).

### 2026-10-12 13:50: PHANTOM final run complete (tag d8196c7, 645 of 645, rc 0)
- Report `logs/rerun/report_phantom.log` (docs: `docs/phantom_exp23/current_rerun/`): 62 of 8,103 assertions fail, all R3 "same TP+FN" between an arm and full (positives differ because local suspension is on and the arms without the OBU engine / quarantine do not hold the flagged flow); none OPEN. **(ii) no ablated arm beats the full arm** (none). (iii) five full-arm series flatter than their CI (A1 delay 55/100 over p, A1/A2 over speed, A1 over AOEI), listed in the report.
- Assertion defects fixed in `batch_assertions.py`: rider flags (tap/sfto/ride) and the switch an arm ablates (lrad_obu for AB1, lrad_rsu for light) are not configuration drift; a TAP-riding run writes no MOBIGUARD CSV by design (guard `enable_tap` in `write_security_metrics_csv`), so R1 accepts csv n/a when cfg tap=1; its metrics M2/M6 come from the closed-loop twin.
- Exp 5 (p = 40): S1 full 0.984 vs TAP 0.852; S2 0.970 vs TAP 0.782; S3 0.981 vs SFTO 0.975 (DR 1.000 both, FPR 0.019 vs 0.025); S4 0.896 vs SFTO 0.740; Lightweight 0.64 / 0.73 / 0.12 / 0.20. Ablations (p = 40): AB1 S1 0.950, S2 0.513 (full 0.984, 0.970); AB10 below full.
- VANGUARD-HF (719 jobs) running, NEXUS (525) queued behind it.

### 2026-10-12 17:55: VANGUARD-HF final run complete (tag d8196c7, 719 of 719, rc 0); NEXUS started
- Report `logs/rerun/report_vanguard.log`: 26 of 9,028 assertions fail, all R3 "same TP+FN" light vs full. **(ii) rows with the ablated arm above full beyond the CI (detection only, seed 1): AB1 A7 p40 0.6131 vs 0.5860 (+0.0271, CI 0.0250); AB1 A7 p80 0.4925 vs 0.4476 (+0.0449, CI 0.0263).** Per-cell M1 rows where AB1 is above full (`docs/vanguard_hf/vanguard_ablations.csv`): p20 S5 0.541 vs 0.509, S6 0.506 vs 0.475; p40 S6 0.541 vs 0.512, S7 0.610 vs 0.583; p60 S8 0.443 vs 0.422; p80 S5 0.444 vs 0.427, S6 0.516 vs 0.513, S7 0.490 vs 0.445, S8 0.387 vs 0.361. (AB7: +0.001 at two cells.) No explanation attached (supervisor 2026-10-12).
- Exp 5 (p = 40): VANGUARD-HF macro M1 0.527 (S5 0.515, S6 0.512, S7 0.583, S8 0.496), Lightweight 0.000, adapted eFADE 0.121. Closed loop: M3 UCR 1.68 / 4.02 / 1.68 / 7.15 %, contained 26 of 27 / 47 of 109 / 25 of 26 / 46 of 108, honest vehicles quarantined 7 / 9 / 0 / 4 (3.5 / 4.5 / 0 / 2.0 %); witness precision/recall A7 58.1 / 96.2 %, A8 100 / 93.3 %.
- Tables: `docs/vanguard_hf/vanguard_exp1-5.csv`, `vanguard_ablations.csv`, new `vanguard_metrics_cl*.csv` (M3, M4, M6, M12, containment, honest quarantines side by side); p = 100 shows DR only.
- Item 1 (local suspension off for un-started HF DO jobs) is in place through the binary wrapper `build/scratch/routing/routing` -> `routing.real`; it applied to 175 of the 436 HF DO jobs (those not started at 16:17), log `results_routing/local_suspension_off.log`. The 261 DO jobs started earlier (all full, AB1, AB4, AB6-AB9 arms) ran with suspension ON. Awaiting the supervisor's decision on rerunning them.

### 2026-10-12 21:30: NEXUS final run complete (tag d8196c7, 525 of 525, rc 0): all three finals done
- Report `logs/rerun/report_nexus.log`: 7 of 6,395 assertions fail (R3 light vs full TP+FN on A2: positives differ, local suspension on); R7 now checks the Manhattan U_thresh 0.13; (ii) none; (iii) none.
- Full NEXUS macro M1 (p 20 / 40 / 60 / 80): 0.847 / 0.839 / 0.771 / 0.708; macro DR 0.882 / 0.884 / 0.873 / 0.849; p = 100 DR 0.813 (M1 and FPR n/a). Macro FPR 0.027 / 0.0065 / 0.0068 / 0.0041 (was up to 17 %). By N (p = 40): 0.837 / 0.840 / 0.837 / 0.798 / 0.789 / 0.745, FPR 0.0065 up to 0.028 at N = 400.
- Baselines (pooled macro M1, scope-limited, out-of-scope = zero): Lightweight 0.20-0.22, TAP 0.19-0.21, SFTO 0.19-0.20, adapted eFADE 0.03-0.05. N3 layer ablations: No-LSTM 0.759 / 0.701 / 0.636 / 0.593, No-ZeroTrust 0.833 / 0.820 / 0.754 / 0.680, **No-Crypto identical to Full to four decimals** at every p (HMAC substitute leaves every decision unchanged; its cost shows in M7, not M1).
- Tables: `docs/nexus/nexus_n1-n3.csv`, new `nexus_metrics_cl.csv` (M4, M6, M7, M11, containment, honest quarantines); p = 100 DR only.
- Open with the supervisor: (1) keep the binary wrapper (`routing` -> `routing.real`) that switched local suspension off for the 175 HF DO jobs not started at 16:17; (2) rerun the 261 HF DO jobs that ran with suspension on (about 60 for AB1/AB6 vs full); (3) extend suspension-off to NEXUS; AB6 A7 (8 runs) and benign N = 340 (2 runs) are held for (1).

### 2026-10-13/14: supervisor's "100 %" list: changes applied (build fa7edf5) and smoke results (seeds 2 and 3, nothing on seed 1)
Full per-cell output: `docs/SMOKE_2026-10-13.md` (script `scripts/smoke_report_2026-10-13.py`). Summary:
- R1 (`--crn`, N = 340 redrawn): the N=340 dip is gone in every variant (before 0.375 / 0.408 / 0.487 ... at N = 340 against 0.50-0.69 at 280 and 400; after 0.465-0.658); but series are not monotone in 6 of 8 (variant, seed) pairs and 3 of 8 still show a one-point dip (A6 s2, A8 s3, plus AOEI A5/A7/A8 s3): noise of about +-0.05 between points. FAIL as specified.
- P1 PASS (S1, S2 at 55 ms, p40 and p80: full 0.93-0.99 against TAP 0.78-0.89, 8 of 8).
- P3 FAIL: adaptive above static at v10 only (static detects nothing); static above at v60 (+0.02, both seeds) and v140 seed 2 (+0.05).
- P4 / N1 FAIL, cause: the false positives are S4 (401-402 node-cycles) on never-attacked central RSUs 34-36, 43-44, 51-53, 59 at benign occupancy 0.37-0.60 (mean 0.60) against U_thresh 0.37 calibrated at N = 200; S3 has no false positive. NEXUS A3: Full 0.970 vs No-LSTM 0.970 (p20), SFTO above Full at N = 400 (0.892 vs 0.875).
- H1: rescoring on S5-S8/LSTM/witness leaves FPR unchanged (S1/S2 are not in the false-positive list); FP sources at low p / low AOEI: witness duplication alerts (1,017-2,528 node-cycles), R_anom (511-1,203), LSTM (121-251).
- H2 FAIL: AB1 is not worse than full on M3/M4 in closed loop (A5 s2 M4 4 ms vs 1,098; A6 s3 M3 5.83 vs 4.05 but M4 1,771 vs 5,169); HF AB1 is a null ablation by construction (the OBU stage computes no hidden-forwarding signature).
- H5 / N4 FAIL: honest vehicles quarantined A5 p100 7.5 / 5.0 %, NEXUS A5 N = 100 8.0 / 9.0 %, A6 N = 100 8.0 / 7.0 %; every honest quarantine is 3 decrements of one cause (TC_S5, or TC_OTHER from the S6-S8 explicit penalty); the emitter override did not change it. Cause not yet isolated: needs one diagnostic run logging accused / emitter-found per penalty.
- Y1 FAIL: both below compromise only in all 8 cells; denominators equal within 5 %; control-plane breach falls with speed (A1 0.204 -> 0.114, A3 0.143 -> 0.074).

### 2026-10-16: supervisor audit (8 of 32 experiments meet the four requirements). Decisions A1-A6, Build 1, Build 2
- **A (scoring and reporting), done now, no rerun:** audit branch commits 1dc4227 and a2bf01c applied (f1ea346, the path rewrite, skipped; trailers removed). A1 per-action HF label is the scorer default (A6 detection-only: DR 0.953, FPR 16.79 %, as the audit). A2/A3: `scripts/audit_cycle_metrics.py` + `scripts/all_metrics.py` write one per-cycle CSV per run (`results_routing/cycle_metrics/metrics_<tag>.csv`: instantaneous value and running average of M1, DR, FPR, M2 TVR, M3 UCR, M6, M7, M10, M11, PDR) and `docs/all_metrics_<paper>.csv` (mean +- 95 % CI; M6 PHANTOM Exp 5 A1 closed loop 22.26 +- 1.36 ms, not the last row 12.3). A4/A5/A6: `scripts/final_tables_v2.py` -> `docs/final_tables/<paper>_<exp>.csv` (every metric, UFCR n/a for data-plane variants, p = 100 DR only, own-metric ablations with no M1, time to detection beside M1 for every method).
- **Build 1 (HF side), tag 63951a0:** `--audit_no_oracle` default on (R_anom rule and emitter map out; the LSTM counters at the HF receive sites are gated on the observable copy: addressed to me, not the flow destination, hop proof fails), witness accuses the first node on the path whose hop proof fails, S5-S8 penalties after RSU.Confirm from 2 distinct reporters (`--hf_confirm_k`), `--audit_metric_fix` default on (series writes per-cycle values, latency over delivered packets), M7 = signature + only the proofs the arm produces, M11 = the poisoned FlowMods compromised controllers actually issue (one per RSU of a compromised controller per second through the real endorsement path, `--ufcr_per_rsu`), optimization.py call removed, AB1 RSU evaluation time (`--rsu_eval_us` 0.70 us, measured: `docs/RSU_EVAL_TIME_2026-10-16.md`). LSTM retrain (3x) NOT done: the smoke runs the LSTM off, as the audit did.
- **Build 2 (delay and TCAM side), code written, not built:** S1 baseline increasing with speed (NNLS calibration pending), S4 relative to the RSU's own EWMA (theta_rel 0.18 by the U_thresh rule, `docs/calibration/s4_relative.json`: MCC 0.8737 at FPR 0.86 % against 0.8733 for the absolute rule on the same data), Hydra control-plane windows so the compromise axis acts on all eight variants. The rate sweep (3.2, 5, 10, 20, 40 pkt/s) needs no code.
