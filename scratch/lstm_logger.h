#include <deque>
#include <algorithm>
#include <sstream>
#ifndef LSTM_LOGGER_H
#define LSTM_LOGGER_H

// =========================================================================
// lstm_logger.h — MOBIGUARD LSTM training data logger
//
// Implements eq:lstm_input logging for the Federated LSTM pipeline.
// Writes one CSV row per RSU per 1 Hz cycle when --training=1 is passed.
//
// Output path:
//   /home/sdvn_hidden_attacks/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing/
//       lstm_training/RSU_{r}/Attack{v}_{pct}[_d{X}ms]_seed{s}.csv
//
// CSV columns (10 features + escalation flag + metadata + live-inference
// result + label-only HF ground-truth column, full eq:lstm_input order):
//   cycle, rsu_id, delta_t, lambda_PI, U_TCAM,
//   zkp_delay_fail, zkp_hop_fail, rho, v_bar, d_div, a_tp, r_anom,
//   escalated, label, lstm_anomaly_score, d_lstm, hf_send_gt
//
// `hf_send_gt` (2026-08-02, Issue 1 fix): per-RSU count of hidden-duplicate
// SEND events this cycle (Δ(g_lstm_hf_sendgt_count[r]), crypto_layer.h) —
// fires at attack-injection time, independent of r_anom's receive-side
// signal. NOT part of FEATURES in preprocessor.py; exists only so the A5-A8
// ground-truth window label doesn't reuse a value also fed to the model as
// input feature #10 (r_anom). See g_lstm_hf_sendgt_count's declaration.
//
// `r_anom` (2026-07-26, eq:feat_ranom): per-RSU rate of distinct packets
// received at an unauthorized destination this cycle, attributed to this
// RSU as the malicious forwarder. Computed as Δ(g_lstm_ranom_count[r])
// since last cycle (crypto_layer.h declares the counter; incremented at
// the same MacRx insertion points that already feed zkp_hop_fail for
// hidden-forwarding receptions). Added because empirical analysis showed
// the original 7 features carry no reliable, non-confounded signal for
// hidden forwarding (A5-A8) once time-of-run drift is controlled for via
// a benign baseline comparison — r_anom directly observes the copy event
// instead of inferring it indirectly. Empirically validated (2026-07-26):
// genuine effect 2.1-5.9 vs. baseline drift 0 across all four HF variants.
//
// `d_div`/`a_tp` (2026-07-26, eq:feat_ddiv/eq:feat_atp; corrected 2026-07-28
// per main.tex:5783-5794): added alongside r_anom to complete the
// originally-proposed 3-feature set. Computed from dedicated local delivery
// counters (g_lstm_flow0_dest_set / g_lstm_flow0_total_delivery_count /
// g_lstm_flow0_legit_count, all in crypto_layer.h, populated at the MacRx
// receive sites in routing.cc) — genuinely independent of r_anom's
// blockchain-receipt-log source, as main.tex requires ("D_div is computed
// from per-source per-destination byte counts logged at each RSU"; "A_tp is
// computed from per-flow directional byte rate logs"). The 2026-07-26
// version derived both as deterministic transforms of r_anom's delta, which
// was a spec deviation, not a harmless simplification — it collapsed three
// features main.tex designs as independent defense-in-depth signals down to
// one. |P(v,.)|=1 still holds in this sim (HF only ever targets one
// demanding flow, flow 0, so it has exactly one authorized destination at
// any instant) — that part of the original reasoning was correct and is
// kept.
//
// `escalated`: whether >=1 OBU rule-engine escalation (D_OBU==1,
// eq:composite_light) targeted this RSU during this cycle (main.tex
// §5039/5307's "escalation to LSTM detector" — see g_lstm_escalation_count
// below for the full rationale). Logged, not used to gate whether a row
// is written — eq:lstm_threshold's per-RSU calibration needs the full
// continuous benign population regardless of escalation state; this
// column lets the offline pipeline build an escalation-conditioned view
// on top of the same data instead.
//
// `lstm_anomaly_score`/`d_lstm`: only populated when --enable_lstm_inference=1
// AND a trained model was successfully loaded (lstm_pipeline/lstm_weights_cpp.bin
// must already exist); 0/0 otherwise, including during the per-RSU
// LSTM_WINDOW-cycle bootstrap before the sliding window first fills. See
// lstm_inference.h and PENDING_FIXES.md Fix 17 for the live inference path.
// `d_lstm` (as flag_LSTM) is also read live by lrad.h and OR'd into D_RSU —
// these columns are not just an offline-training export, they mirror what
// actually drove the live detection decision that cycle (see
// docs/LSTM_LIVE_INTEGRATION_STATUS.md, 2026-07-27).
//
// Inclusion rule (same as s1_detection.h):
//   Include inside routing.cc AFTER all global variable declarations,
//   after crypto_layer.h, tcam_attack_helper.h, and s1_detection.h.
//   All globals are accessed directly — no externs needed.
//
// Call sites in routing.cc:
//   1. lstm_logger_init(N_RSUs, results_dir) — once from
//      initialise_stub_attack_state() after N_RSUs is finalised.
//   2. lstm_log_rsu_cycle(r, rho_t, v_bar_t, obs_delay, results_dir)
//      — inside the per-RSU loop in calculate_performance_evaluation_metrics().
// =========================================================================

#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <set>
#include <cstdio>
#include <cstdlib>
#include <cmath>
#include <iterator>
#include "lstm_inference.h"   // live in-sim forward pass — main.tex sec:fed_lstm

// g_packetin_count (PACKET_IN/table-miss rate source for S4's λ_PI, same
// counter S4 already reports) is declared extern in tcam_attack_helper.h and
// tcam_detection.h, both included before this header per the inclusion-order
// rule at the top of this file — no local extern needed here (same pattern
// as g_tcam_rule_count's use below, at U_TCAM).
//
// HANDOVER_2026-08-07.md §5: λ_PI previously read g_slowpath_hit_count, which
// is incremented ONLY on A3/A4 AND only once the TCAM table is completely
// full (routing.cc:121308's gate) — a condition that can never occur in a
// benign run, so every training row had λ_PI≡0 and the exported scaler's std
// was exactly 1.0 (sklearn's zero-variance fallback). g_packetin_count is
// incremented on every PACKET_IN across all variants (routing.cc:121309 and
// tcam_attack_helper.h's attack-injection sites), giving real benign-vs-attack
// variance. Point this feature at the same counter S4 already uses.

// ── Per-RSU PACKET_IN counter from the previous cycle (λ_PI feature).
// Used to compute Δ(g_packetin_count) for each cycle.
// Sized by lstm_logger_init(); zero-initialised.
static std::vector<int> g_lstm_prev_slowpath;
static bool             g_lstm_logger_ready = false;

// ── Per-RSU R_anom counter from the previous cycle (eq:feat_ranom).
// Used to compute Δ(g_lstm_ranom_count) the same way λ_PI is computed from
// Δ(g_packetin_count) -- a proper per-window rate, not a cumulative
// ever-fired latch (see g_lstm_ranom_count's declaration in crypto_layer.h
// for why that distinction matters here). Sized by lstm_logger_init().
static std::vector<uint32_t> g_lstm_prev_ranom;

// ── Per-RSU HF send-side ground-truth counter from the previous cycle
// (Issue 1 fix, 2026-08-02). Same delta pattern as g_lstm_prev_ranom above,
// but tracks g_lstm_hf_sendgt_count (crypto_layer.h) -- a send-time signal
// used ONLY to build preprocessor.py's ground-truth label, never fed to the
// model. Sized by lstm_logger_init().
static std::vector<uint32_t> g_lstm_prev_hf_sendgt;

// ── Per-RSU Selective Time Delay (A1/A2) send-side ground-truth counter
// from the previous cycle (Fix 2, supervisor-approved 2026-08-25). Same
// delta pattern as g_lstm_prev_hf_sendgt above, but tracks
// g_lstm_std_sendgt_count (crypto_layer.h) -- a send-time signal used ONLY
// to build the A1/A2 ground-truth label, never fed to the model. Sized by
// lstm_logger_init().
static std::vector<uint32_t> g_lstm_prev_std_sendgt;
// A3/A4 TCAM injection counter from the previous cycle (2026-08-28). Same
// delta pattern as its hf_/std_ siblings; label-only, never a model feature.
static std::vector<uint32_t> g_lstm_prev_tcam_sendgt;

// ── D_div/A_tp (eq:feat_ddiv, eq:feat_atp): flow 0's legit-delivery delta,
// computed ONCE PER CYCLE (not once per RSU) since lstm_log_rsu_cycle() is
// called once per RSU inside the same cycle's per-RSU loop -- consuming
// the delta on the first RSU's call and returning 0 for the rest, unlike
// R_anom/lambda_PI's per-RSU deltas. Cached and only recomputed when the
// cycle number changes; every RSU call within the same cycle reuses the
// cached value. Not sized by lstm_logger_init() (global, not per-RSU).
static uint32_t g_lstm_prev_flow0_legit        = 0;
static int      g_lstm_flow0_legit_cycle_cached = -1;
static double   g_lstm_flow0_legit_delta_cached = 0.0;

// ── D_div/A_tp numerator/denominator snapshots (eq:feat_ddiv, eq:feat_atp;
// main.tex:5783-5794). g_lstm_flow0_dest_set/g_lstm_flow0_total_delivery_count
// (crypto_layer.h) are global running-window accumulators, not per-RSU, so
// (like g_lstm_flow0_legit_delta_cached above) they must be snapshotted then
// reset exactly once per cycle — not once per RSU — even though
// lstm_log_rsu_cycle() is called once per RSU inside the same cycle's
// per-RSU loop. Refreshed in the same cache-refresh block as
// g_lstm_flow0_legit_delta_cached below.
static uint32_t g_lstm_ddiv_count_cached     = 0;
static uint32_t g_lstm_total_delivery_cached = 0;

// ── Item 3 (2026-09-05): per-RSU snapshots of the same three quantities, used
// when --lstm_ddiv_atp_per_rsu is on. Same once-per-cycle snapshot-then-clear
// discipline as the globals above, for the same reason: lstm_log_rsu_cycle() is
// called once per RSU within one cycle, so the live maps must be frozen before
// the first RSU consumes them and cleared only once. Per-cycle counts directly
// (no running delta), which is why there is no _prev_ companion here.
// Round 8 smoke-test per-cycle cache (see the emit block for why).
static std::map<uint32_t, uint32_t> g_ddiv_smoke_counts_cached;
static int                          g_ddiv_smoke_cycle_cached = -1;

static std::map<uint32_t, uint32_t> g_lstm_ddiv_by_rsu_cached;
static std::map<uint32_t, uint32_t> g_lstm_total_delivery_by_rsu_cached;
static std::map<uint32_t, uint32_t> g_lstm_legit_by_rsu_cached;

// ── Rule-engine → LSTM escalation counter (main.tex §5039/5307:
// "Escalation to LSTM detector: immediate escalation occurs when the
// lightweight anomaly score >= 0.5"). D_OBU (eq:composite_light) is a
// strict boolean OR of S1/S2-partial/S3/S4 — there is no separate
// continuous "score" defined anywhere in main.tex's equations, so
// "score >= 0.5" is equivalent to "D_OBU == 1" (D_OBU in {0,1}).
// main.tex:4159-4160 confirms the intended wiring explicitly: "LRAD-OBU
// pre-filters, escalates to LRAD-RSU and BRFA-v2 LSTM" — i.e. the SAME
// D_OBU escalation that triggers LRAD-RSU (already implemented in
// lrad.h) must also be visible to the LSTM side.
//
// Incremented by lrad.h's process_escalation_at_rsu() (included after
// this header, so it can reference this vector directly) once per
// escalation event actually delivered to RSU r this cycle. Read and
// reset to 0 by lstm_log_rsu_cycle() below, so each logged row carries
// whether >=1 OBU escalation targeted this RSU during that cycle.
// Sized by lstm_logger_init(); zero-initialised.
static std::vector<uint32_t> g_lstm_escalation_count;

// ── Live in-sim LSTM inference state (main.tex sec:fed_lstm, gated by
// --enable_lstm_inference=1; see crypto_layer.h for the flag and
// PENDING_FIXES.md Fix 17 for why this was previously missing and why a
// hand-rolled forward pass, not LibTorch, is used). g_lstm_model is the
// SAME federated global model every RSU uses for its own local inference
// (one shared model, per-RSU thetas) — matches how fed_aggregator.py
// actually trains (one W_global, per-RSU calibrated theta^(k)).
static mglstm::LSTMAutoencoderWeights g_lstm_model;
static bool                           g_lstm_model_loaded = false;
static const int                      LSTM_WINDOW = 10;  // must match preprocessor.py's WINDOW
// Per-RSU sliding buffer of NORMALISED eq:lstm_input feature vectors
// (oldest-first, capped at LSTM_WINDOW). Sized by lstm_logger_init().
static std::vector<std::vector<std::vector<float>>> g_lstm_rsu_window;
// Most recent inference result per RSU (0/false until the sliding window
// has filled to LSTM_WINDOW entries — main.tex §5039's bootstrap period).
static std::vector<float> g_lstm_last_score;
static std::vector<bool>  g_lstm_last_dlstm;
// Supervisor Fix 2 (2026-08-14), recalibrated round 8 (2026-09-07):
// high-confidence tier, now score > LSTM_HC_THETA (absolute, see below).
// It formerly read LSTM_HC_MULT * theta_used
// (the SAME effective per-RSU theta lstm_detect() decided
// g_lstm_last_dlstm against, via its theta_used out-param — not a separately
// recomputed threshold). Read by lrad.h to decide whether an LSTM-only D_RSU
// trigger is allowed to reach the shared BTMM trust-evaluation call; see the
// call site there for why this is the closest faithful mapping of the
// supervisor's "soft detections don't trigger trust_update_negative()" spec
// onto this codebase (there is no LSTM-keyed trust_update_negative() call to
// gate directly — grep confirms every such call site is crypto/timing-keyed,
// not LSTM-keyed).
static std::vector<bool>  g_lstm_high_confidence;
// Round 8 recalibration (2026-09-07). LSTM_HC_MULT is RETIRED.
//
// The tier used to be score > LSTM_HC_MULT * theta_used, which tied its
// strictness to each RSU's own theta. Per-RSU theta spans 0.0064..8.30
// (fed_summary.json, 64 RSUs, median 0.134), so the bar ranged 0.013..16.6
// -- a ~1000x spread in strictness that tracked nothing but theta's scale.
// At the top of that range it exceeds the maximum attainable anomaly score
// and can never fire; at the bottom it sits near the benign MEAN and fires
// constantly. Measured on the benign validation split (40,023 windows):
//
//     detection   (score > theta)      9.52% benign fire rate
//     OLD HC tier (score > 2*theta)    4.20%   <- not a strict tier at all
//     NEW HC tier (score > theta_HC)   0.10%
//
// A 4.20% benign rate on the tier that is allowed to reach BTMM trust
// evaluation is a live contributor to indiscriminate quarantine.
//
// Per the supervisor's instruction the fix is NOT an offset (that would
// still be theta-scale-coupled) but the tier's own absolute threshold,
// calibrated like the main one: an empirical cut on the benign validation
// split at a stricter operating point (99.9th pct vs theta's ~99th).
// Produced by lstm_pipeline/src/calibrate_hc_theta.py -> hc_theta.json.
// MUST be regenerated by that script after any retrain -- it is a property
// of the trained model, not a constant.
static float               LSTM_HC_THETA = 945.156677f; // audit 2026-10-17: hc_theta.json recalibrated (p99.9, 55,981 benign val windows, seeds 2,3) on the detection-only re-collection; was 386.744202f.
// (previous comment follows)
// // hc_theta.json, p99.9 of benign validation reconstruction error (seeds 2,3; 55,866 windows), 2026-10-09 retrain on train seeds 6-8 (was 39.824066, 2026-09-11 model)
// Round 11 (2026-09-11): the classifier-head path (--enable_lstm_cls=1) scores
// P(attack) in [0,1], so LSTM_HC_THETA -- a reconstruction-error value -- was
// unreachable there (12.63 before the retrain, 39.82 after) and the tier never
// fired under the classifier head. This is that path's own bar, on the
// probability scale: the 99.9th percentile of benign in-sim P(attack) over the
// INSIMCAL runs cls_theta.json was fitted on (55,488 windows; 0.101% benign fire
// rate, in-sample). Produced by lstm_pipeline/src/calibrate_hc_theta_cls_insim.py
// -> hc_theta_cls.json; regenerate together with cls_theta.json after any retrain.
static float               LSTM_HC_THETA_CLS = 0.979359f;  // hc_theta_cls.json, p99.9 benign in-sim P(attack), 2026-09-11

// Canonical CSV header (2026-08-25, supervisor-approved Fix 2: std_send_gt
// appended, 19 columns. See g_lstm_std_sendgt_count's declaration
// (crypto_layer.h) for why A1/A2 need an injection-side ground-truth column
// independent of delta_t_exceeded/g_s1_gt_delay_exceeded/g_s2_gt_delay_exceeded.
// Kept as a single constant so lstm_migrate_stale_header() and the writer
// below can never drift apart. Both hf_send_gt and std_send_gt are
// label-only, NOT part of FEATURES in preprocessor.py -- see their
// respective counters' declarations (crypto_layer.h) for why each must stay
// separate from the detector-facing signal it grounds (r_anom, delta_t).
static const char* LSTM_CSV_HEADER =
    "cycle,rsu_id,delta_t,lambda_PI,U_TCAM,"
    "zkp_delay_fail,zkp_hop_fail,rho,v_bar,d_div,a_tp,r_anom,escalated,label,"
    "lstm_anomaly_score,d_lstm,hf_send_gt,delta_t_exceeded,std_send_gt,tcam_send_gt,ev_label";
// 2026-08-14..2026-08-25 format, 18 columns -- same as current but no
// std_send_gt (appended at the very end).
[[maybe_unused]] static const char* LSTM_CSV_HEADER_19COL =
    "cycle,rsu_id,delta_t,lambda_PI,U_TCAM,"
    "zkp_delay_fail,zkp_hop_fail,rho,v_bar,d_div,a_tp,r_anom,escalated,label,"
    "lstm_anomaly_score,d_lstm,hf_send_gt,delta_t_exceeded,std_send_gt";
static const size_t LSTM_CSV_19COL_NCOLS = 19;
[[maybe_unused]] static const char* LSTM_CSV_HEADER_18COL =
    "cycle,rsu_id,delta_t,lambda_PI,U_TCAM,"
    "zkp_delay_fail,zkp_hop_fail,rho,v_bar,d_div,a_tp,r_anom,escalated,label,"
    "lstm_anomaly_score,d_lstm,hf_send_gt,delta_t_exceeded";
static const size_t LSTM_CSV_18COL_NCOLS = 18;
// 2026-08-02..2026-08-14 format, 17 columns -- same as current but no
// delta_t_exceeded (appended at the very end), and delta_t was a mean.
[[maybe_unused]] static const char* LSTM_CSV_HEADER_17COL =
    "cycle,rsu_id,delta_t,lambda_PI,U_TCAM,"
    "zkp_delay_fail,zkp_hop_fail,rho,v_bar,d_div,a_tp,r_anom,escalated,label,"
    "lstm_anomaly_score,d_lstm,hf_send_gt";
static const size_t LSTM_CSV_17COL_NCOLS = 17;
// 2026-07-26..2026-08-02 format, 16 columns -- same as current but no
// hf_send_gt (appended at the very end).
[[maybe_unused]] static const char* LSTM_CSV_HEADER_16COL =
    "cycle,rsu_id,delta_t,lambda_PI,U_TCAM,"
    "zkp_delay_fail,zkp_hop_fail,rho,v_bar,d_div,a_tp,r_anom,escalated,label,"
    "lstm_anomaly_score,d_lstm";
static const size_t LSTM_CSV_16COL_NCOLS = 16;
// 2026-07-26 R_anom-only format, 14 columns -- same as current but no
// d_div/a_tp (inserted between v_bar and r_anom).
[[maybe_unused]] static const char* LSTM_CSV_HEADER_14COL =
    "cycle,rsu_id,delta_t,lambda_PI,U_TCAM,"
    "zkp_delay_fail,zkp_hop_fail,rho,v_bar,r_anom,escalated,label,"
    "lstm_anomaly_score,d_lstm";
static const size_t LSTM_CSV_14COL_NCOLS = 14;
// Fix 16/17 format, 13 columns -- same as current but no r_anom/d_div/a_tp.
[[maybe_unused]] static const char* LSTM_CSV_HEADER_13COL =
    "cycle,rsu_id,delta_t,lambda_PI,U_TCAM,"
    "zkp_delay_fail,zkp_hop_fail,rho,v_bar,escalated,label,"
    "lstm_anomaly_score,d_lstm";
static const size_t LSTM_CSV_13COL_NCOLS = 13;
// Pre-Fix-16/17 header: same leading 9 fields, but `label` is the LAST
// field (no escalated/lstm_anomaly_score/d_lstm/r_anom/d_div/a_tp) — 10
// columns total.
[[maybe_unused]] static const char* LSTM_CSV_HEADER_LEGACY =
    "cycle,rsu_id,delta_t,lambda_PI,U_TCAM,"
    "zkp_delay_fail,zkp_hop_fail,rho,v_bar,label";
static const size_t LSTM_CSV_LEGACY_NCOLS = 10;

// =========================================================================
// lstm_migrate_stale_header():
// Fix 20 — a training CSV created before Fix 16/17 added the `escalated`/
// `lstm_anomaly_score`/`d_lstm` columns carries the legacy 10-column
// header, with `label` as the LAST field. Opening such a file in append
// mode (as lstm_log_rsu_cycle() does) and writing new 13-column rows —
// where `escalated` is INSERTED BEFORE `label`, not appended after it —
// under the stale header does not just mismatch the column count: a
// naive "replace the header text only" migration would leave old rows'
// `label` value sitting in the new format's `escalated` column position,
// silently corrupting the ground-truth attack label on every legacy row.
// See PENDING_FIXES.md Fix 20 — caught the column-count version of this
// corruption on a real production file during Fix 16 verification,
// 2026-07-18; the row-shift risk was caught in code review while fixing
// it, before ever running against real data.
//
// Each existing legacy (10-field) row is therefore rewritten field-by-field
// into the new column order (escalated=0, lstm_anomaly_score=0,
// d_lstm=0 for all migrated rows — these features did not exist yet when
// legacy rows were collected, matching the "0/0 otherwise" default this
// file already documents for rows where live inference wasn't active).
// Rows that already match the new format, or any row whose field count is
// neither 10 nor 13 (unexpected — logged, left untouched, not migrated),
// are passed through as-is.
//
// Called once per path per process (tracked via g_lstm_migrated_paths) right
// before the append-mode open, so the one-time rewrite cost is paid at most
// once per file per run, not once per cycle. If the file doesn't exist yet,
// or its header already matches LSTM_CSV_HEADER, this is a no-op.
// =========================================================================
static std::set<std::string> g_lstm_migrated_paths;

inline std::vector<std::string> lstm_split_csv(const std::string& line)
{
    std::vector<std::string> out;
    std::stringstream ss(line);
    std::string field;
    while (std::getline(ss, field, ',')) out.push_back(field);
    return out;
}

inline void lstm_migrate_stale_header(const std::string& path)
{
    if (g_lstm_migrated_paths.count(path)) return;
    g_lstm_migrated_paths.insert(path);

    std::ifstream in(path);
    if (!in.is_open()) return;   // file doesn't exist yet — nothing to migrate

    std::string first_line;
    if (!std::getline(in, first_line) || first_line.empty()) return; // empty file

    if (first_line == LSTM_CSV_HEADER) return;   // already current format

    std::vector<std::string> rest;
    std::string line;
    while (std::getline(in, line)) rest.push_back(line);
    in.close();

    size_t n_migrated = 0, n_passthrough = 0, n_unexpected = 0;
    std::vector<std::string> migrated_rows;
    migrated_rows.reserve(rest.size());
    for (const auto& row : rest)
    {
        if (row.empty()) continue;
        std::vector<std::string> f = lstm_split_csv(row);
        // D_div/A_tp default to 1.0 when migrating old rows (NOT 0, unlike
        // every other migrated field below) -- their eq:feat_ddiv/eq:feat_atp
        // "no attack" resting value is 1.0 (one authorized destination,
        // fully-authorized throughput), not 0. Defaulting to 0 would make
        // every migrated old row look like a maximal anomaly on these two
        // columns, which is wrong -- 1.0 correctly encodes "unknown, assume
        // benign" the same way 0 does for the flag-style columns.
        if (f.size() == LSTM_CSV_LEGACY_NCOLS)
        {
            // Legacy row: fields 0..8 = cycle..v_bar, field 9 = label.
            // Insert d_div=1, a_tp=1, r_anom=0, escalated=0 before label,
            // append lstm_anomaly_score=0 and d_lstm=0 at the end.
            std::ostringstream o;
            for (size_t i = 0; i < 9; ++i) o << f[i] << ",";
            o << "1" << "," << "1" << "," << "0" << "," << "0" << "," << f[9]
              << "," << "0" << "," << "0";
            migrated_rows.push_back(o.str());
            ++n_migrated;
        }
        else if (f.size() == LSTM_CSV_13COL_NCOLS)
        {
            // Pre-r_anom row: fields 0..8 = cycle..v_bar, field 9 = escalated,
            // field 10 = label, fields 11..12 = lstm_anomaly_score,d_lstm.
            // Insert d_div=1, a_tp=1, r_anom=0 between v_bar and escalated.
            std::ostringstream o;
            for (size_t i = 0; i < 9; ++i) o << f[i] << ",";
            o << "1" << "," << "1" << "," << "0" << ",";
            for (size_t i = 9; i < 13; ++i) o << f[i] << (i < 12 ? "," : "");
            migrated_rows.push_back(o.str());
            ++n_migrated;
        }
        else if (f.size() == LSTM_CSV_14COL_NCOLS)
        {
            // R_anom-only row: fields 0..8 = cycle..v_bar, field 9 = r_anom,
            // field 10 = escalated, field 11 = label, fields 12..13 =
            // lstm_anomaly_score,d_lstm. Insert d_div=1, a_tp=1 between
            // v_bar and r_anom.
            std::ostringstream o;
            for (size_t i = 0; i < 9; ++i) o << f[i] << ",";
            o << "1" << "," << "1" << ",";
            for (size_t i = 9; i < 14; ++i) o << f[i] << (i < 13 ? "," : "");
            migrated_rows.push_back(o.str());
            ++n_migrated;
        }
        else if (f.size() == LSTM_CSV_16COL_NCOLS)
        {
            // Pre-hf_send_gt row (2026-07-26..2026-08-02): all 16 fields
            // already in current order, just missing the trailing hf_send_gt
            // column. Append 0 -- these rows predate the counter's existence,
            // same "unknown, assume no attack activity" default the rest of
            // this function uses for absent columns.
            migrated_rows.push_back(row + ",0");
            ++n_migrated;
        }
        else if (f.size() == LSTM_CSV_17COL_NCOLS)
        {
            // Pre-delta_t_exceeded row (2026-08-02..2026-08-14): all 17
            // fields already in current order, just missing the trailing
            // delta_t_exceeded column. Append 0 -- same "unknown, assume no
            // exceedance" default the rest of this function uses for absent
            // columns. NOTE: this row's own `delta_t` value is still a MEAN
            // (pre-Fix-3 semantics), not a max -- the migration only adds
            // the missing column, it cannot retroactively change what an
            // old row's delta_t meant when it was collected.
            migrated_rows.push_back(row + ",0");
            ++n_migrated;
        }
        else if (f.size() == LSTM_CSV_18COL_NCOLS)
        {
            // Pre-std_send_gt row (2026-08-14..2026-08-25): all 18 fields
            // already in current order, just missing the trailing
            // std_send_gt column. Append 0 -- these rows predate the
            // counter's existence, same "unknown, assume no attack-
            // conforming delay injected" default the rest of this function
            // uses for absent columns.
            migrated_rows.push_back(row + ",0");
            ++n_migrated;
        }
        else if (f.size() == LSTM_CSV_19COL_NCOLS)
        {
            // Pre-tcam_send_gt row (2026-08-27..2026-08-28): all 19 fields
            // already in current order, missing only the trailing
            // tcam_send_gt. Append 0 -- same "unknown, assume no injection"
            // default every prior column addition used here.
            migrated_rows.push_back(row + ",0");
            ++n_migrated;
        }
        else if (f.size() == 20)
        {
            // Pre-ev_label row (2026-08-28..2026-10-09): all 20 fields in current order, missing only the trailing
            // ev_label. Append 0 = "unknown"; the LSTM preprocessor refuses to train on files without a real ev_label.
            migrated_rows.push_back(row + ",0");
            ++n_migrated;
        }
        else if (f.size() == 21)
        {
            migrated_rows.push_back(row);   // already current format
            ++n_passthrough;
        }
        else
        {
            std::cerr << "[LSTM_LOGGER] WARNING: " << path
                       << " has a row with " << f.size()
                       << " fields (expected 10/13/14/16/17/18/19 legacy or 20 current) — "
                       << "left unmigrated: " << row << std::endl;
            migrated_rows.push_back(row);
            ++n_unexpected;
        }
    }

    std::string tmp_path = path + ".migrate_tmp";
    std::ofstream out(tmp_path, std::ios::trunc);
    if (!out.is_open())
    {
        std::cerr << "[LSTM_LOGGER] WARNING: could not open " << tmp_path
                   << " to migrate stale header in " << path << std::endl;
        return;
    }
    out << LSTM_CSV_HEADER << "\n";
    for (const auto& l : migrated_rows) out << l << "\n";
    out.close();

    if (std::rename(tmp_path.c_str(), path.c_str()) != 0)
    {
        std::cerr << "[LSTM_LOGGER] WARNING: failed to replace " << path
                   << " with migrated header (tmp file left at " << tmp_path
                   << ")" << std::endl;
    }
    else
    {
        std::cout << "[LSTM_LOGGER] Migrated stale CSV header: " << path
                   << " (" << n_migrated << " legacy rows migrated, "
                   << n_passthrough << " already current, "
                   << n_unexpected << " unexpected left as-is)" << std::endl;
    }
}

inline std::string lstm_weights_bin_path()
{
    // $HOME-relative into the git repo checkout (g13_project_repo), not the
    // ns-3.35 tree — the weights file lives in lstm_pipeline/ in this repo.
    // A prior version hardcoded ".../ns-allinone-3.35/ns-3.35/final yr project
    // updated/Final-Year-project/..." which never existed on this host and,
    // even if it had, $HOME/ns-allinone-3.35 is a symlink into a DIFFERENT
    // group's ns-3 checkout (ns3-workspace) on this shared account.
    std::string dir = "/home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project/";
    const char* home = std::getenv("HOME");
    if (home)
        dir = std::string(home) + "/ns3_g13/g13_project_repo/Final-Year-project/";
    return dir + "lstm_pipeline/lstm_weights_cpp.bin";
}

inline std::string lstm_hf_theta_json_path()
{
    std::string dir = "/home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project/";
    const char* home = std::getenv("HOME");
    if (home)
        dir = std::string(home) + "/ns3_g13/g13_project_repo/Final-Year-project/";
    return dir + "lstm_pipeline/hf_theta.json";
}

// Supervisor Change 2 (2026-08-20): pooled HF-context theta for A5-A8,
// separate from the standard per-RSU theta baked into lstm_weights_cpp.bin.
// -1.0f = not loaded / not enabled -- lstm_detect()'s theta_override
// treats any negative value as "use the normal per-RSU lookup", so an
// absent or unparsed hf_theta.json degrades to today's behavior exactly.
float g_hf_theta_value = -1.0f;

// --cls_theta_file: per-RSU head thresholds recalibrated on another scenario's benign validation runs (paper rule: each RSU's own benign
// validation split, applied per mobility trace). Empty = the Los Angeles file below.
static std::string g_cls_theta_file;
// --nolstm_mode (NEXUS N3 No-LSTM): the sequence model is replaced by a per-feature global benign 99th-percentile detector that produces the same
// binary flag in the same place. Thresholds from --feature_p99_file ({"p99":[11 numbers]}, in the log1p-transformed feature space).
static bool g_nolstm_mode = false;
static std::string g_feat_p99_file;
static std::vector<float> g_feat_p99;
inline void lstm_load_feat_p99()
{
    if (!g_feat_p99.empty() || g_feat_p99_file.empty()) return;
    std::ifstream f(g_feat_p99_file); std::string t((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    size_t a = t.find('['), b = t.find(']', a);
    if (a == std::string::npos || b == std::string::npos) return;
    std::stringstream ss(t.substr(a + 1, b - a - 1)); std::string tok;
    while (std::getline(ss, tok, ',')) g_feat_p99.push_back((float)std::atof(tok.c_str()));
}

inline std::string lstm_cls_theta_json_path()
{
    if (!g_cls_theta_file.empty()) return g_cls_theta_file;
    std::string dir = "/home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project/";
    const char* home = std::getenv("HOME");
    if (home) dir = std::string(home) + "/ns3_g13/g13_project_repo/Final-Year-project/";
    return dir + "lstm_pipeline/cls_theta.json";
}

// Per-RSU P(attack) cut-offs for the classification head (Fix 2, 2026-08-20).
// Empty => fall back to the spec default of P>0.5 for every RSU.
static std::vector<float> g_cls_theta;
// audit 2026-10-22 (--cls_theta_speed_file, empty = off): speed-aware per-RSU head thresholds. Each RSU's cut-off is looked up by the mean vehicle
// speed it observed over the LSTM window (v_bar, m/s -- an input feature the RSU already measures, so no oracle). Table = each RSU's benign p99 of
// P(attack) within each speed bin (floor 0.05), falling back to that RSU's p99 over all speeds where a bin has too few benign windows.
// File: first line "edges e1 .. e(B-1)" (m/s), then one line per RSU: "r theta_0 .. theta_(B-1)".
static std::string g_cls_theta_speed_file;
static std::vector<double> g_cls_speed_edges;
static std::vector<std::vector<float>> g_cls_theta_speed;
static std::vector<std::deque<double>> g_vbar_hist;
inline bool lstm_load_cls_theta_speed(const std::string& path, uint32_t n_rsus)
{
    std::ifstream f(path);
    if (!f.is_open()) return false;
    std::string tok; f >> tok;
    if (tok != "edges") return false;
    std::string line; std::getline(f, line);
    { std::istringstream es(line); double e; while (es >> e) g_cls_speed_edges.push_back(e); }
    g_cls_theta_speed.assign(n_rsus, {});
    uint32_t r; while (f >> r) {
        std::getline(f, line); std::istringstream ts(line); float t;
        if (r < n_rsus) while (ts >> t) g_cls_theta_speed[r].push_back(t);
    }
    g_vbar_hist.assign(n_rsus, {});
    return true;
}
inline float lstm_cls_theta_for(uint32_t r)
{
    if (r < g_cls_theta_speed.size() && r < g_vbar_hist.size() && !g_vbar_hist[r].empty() && !g_cls_theta_speed[r].empty()) {
        double m = 0.0; int n = 0; for (double x : g_vbar_hist[r]) if (x >= 0.0) { m += x; ++n; }
        if (n == 0) return (r < g_cls_theta.size()) ? g_cls_theta[r] : 0.5f;   // no vehicle seen in the window: the RSU's own all-speed cut-off
        m /= (double)n;
        size_t b = (size_t)(std::upper_bound(g_cls_speed_edges.begin(), g_cls_speed_edges.end(), m) - g_cls_speed_edges.begin());
        if (b < g_cls_theta_speed[r].size()) return g_cls_theta_speed[r][b];
    }
    return (r < g_cls_theta.size()) ? g_cls_theta[r] : 0.5f;
}

inline bool lstm_load_cls_theta(const std::string& path, uint32_t n_rsus,
                                 std::vector<float>& out)
{
    std::ifstream f(path);
    if (!f.is_open()) return false;
    std::string c((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    out.assign(n_rsus, 0.5f);
    size_t blk = c.find("\"per_rsu_threshold\"");
    if (blk == std::string::npos) return false;
    // entries look like  "17": 0.83
    for (uint32_t r = 0; r < n_rsus; ++r)
    {
        std::string key = "\"" + std::to_string(r) + "\":";
        size_t k = c.find(key, blk);
        if (k == std::string::npos) continue;
        size_t colon = c.find(':', k);
        if (colon == std::string::npos) continue;
        try { out[r] = std::stof(c.substr(colon + 1)); } catch (const std::exception&) {}
    }
    return true;
}

// Minimal single-field JSON value extraction -- hf_theta.json is a small,
// self-written file (calibrate_hf_theta.py), not arbitrary input, so a full
// JSON parser is unnecessary. Finds "theta_hf": <number> and returns it.
inline bool lstm_load_hf_theta(const std::string& path, float& out)
{
    std::ifstream f(path);
    if (!f.is_open()) return false;
    std::string content((std::istreambuf_iterator<char>(f)),
                         std::istreambuf_iterator<char>());
    size_t key = content.find("\"theta_hf\"");
    if (key == std::string::npos) return false;
    size_t colon = content.find(':', key);
    if (colon == std::string::npos) return false;
    try
    {
        out = std::stof(content.substr(colon + 1));
    }
    catch (const std::exception&)
    {
        return false;
    }
    return true;
}

// =========================================================================
// lstm_make_base_dir():
// Resolves the results_routing base directory the same way routing.cc does,
// so the logger is self-contained and does not depend on the caller passing
// results_dir (which is set after the per-RSU loop in the original code).
// Hardcoded rather than $HOME-relative — see lstm_weights_bin_path() above
// for why: $HOME/ns-allinone-3.35 is a symlink into a different group's
// checkout on this shared account, so a --training=1 run using the old
// $HOME-based path would silently write its LSTM training data into that
// other group's results_routing/ instead of this project's.
// =========================================================================
inline std::string lstm_make_base_dir()
{
    return "/home/sdvn_hidden_attacks/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing/";
}

// =========================================================================
// lstm_logger_init():
// Allocates the previous-cycle slowpath buffer and pre-creates the per-RSU
// output directories so ofstream never fails silently.
// Must be called once after N_RSUs is finalised.
// =========================================================================
inline void lstm_logger_init(uint32_t n_rsus)
{
    // eq:theta_adapt: clear per-RSU warm-up accumulators for this run.
    mglstm::lstm_theta_adapt_reset((size_t)N_RSUs);
    if (g_lstm_logger_ready) return;
    g_lstm_prev_slowpath.assign(n_rsus, 0);
    g_lstm_prev_ranom.assign(n_rsus, 0);
    g_lstm_prev_hf_sendgt.assign(n_rsus, 0);
    g_lstm_prev_std_sendgt.assign(n_rsus, 0);
    g_lstm_prev_tcam_sendgt.assign(n_rsus, 0);
    g_lstm_escalation_count.assign(n_rsus, 0);
    g_lstm_rsu_window.assign(n_rsus, {});
    g_lstm_last_score.assign(n_rsus, 0.0f);
    g_lstm_last_dlstm.assign(n_rsus, false);
    g_lstm_high_confidence.assign(n_rsus, false);
    g_ranom_flag_last.assign(n_rsus, 0);   // Decision 2 rule latch
    g_ranom_rule_prev.assign(n_rsus, 0);   // its own prev-value array
    g_hf_send_flag_last.assign(n_rsus, 0); // item 9 correction: send-side latch
    g_hf_send_rule_prev.assign(n_rsus, 0); // its own prev-value array
    g_hf_activity_latch.assign(n_rsus, 0);  // HF truth latch (hf_truth_latched)
    g_dw_activity_last.assign(n_rsus, 1);  // Decision 4 activity latch (default: ungated)
    g_lstm_logger_ready = true;

    // Live inference is independent of --training (which only controls
    // whether this run COLLECTS new training data) — an evaluation-only
    // run (training=0) can still load and run a previously-trained model.
    if (enable_lstm_inference)
    {
        std::string path = lstm_weights_bin_path();
        std::string err;
        if (mglstm::load_lstm_weights(path, g_lstm_model, &err))
        {
            g_lstm_model_loaded = true;
            std::cout << "[LSTM_INFERENCE] Loaded weights from " << path
                      << " (n_rsus_theta=" << g_lstm_model.theta.size()
                      << " global_theta=" << g_lstm_model.global_theta << ")" << std::endl;

            if (enable_lstm_cls)
            {
                if (!g_lstm_model.has_cls)
                    std::cerr << "[LSTM_INFERENCE] WARNING: --enable_lstm_cls set but the "
                              << "loaded weights contain no fc_cls block -- falling back to "
                              << "the reconstruction path" << std::endl;
                else
                {
                    std::string cp = lstm_cls_theta_json_path();
                    bool ok = lstm_load_cls_theta(cp, n_rsus, g_cls_theta);
                    std::cout << "[LSTM_INFERENCE] classification head ACTIVE (cls_hidden="
                              << g_lstm_model.cls_hidden << "), per-RSU thresholds "
                              << (ok ? "from " + cp : std::string("unavailable -- using P>0.5"))
                              << ", high-confidence tier P>" << LSTM_HC_THETA_CLS
                              << std::endl;
                    if (!g_cls_theta_speed_file.empty()) {
                        bool sok = lstm_load_cls_theta_speed(g_cls_theta_speed_file, n_rsus);
                        std::cout << "[LSTM_INFERENCE] speed-aware per-RSU thresholds " << (sok ? "from " + g_cls_theta_speed_file : std::string("NOT LOADED"))
                                  << ", " << (g_cls_speed_edges.size() + 1) << " speed bins" << std::endl;
                    }
                }
            }
            if (enable_hf_theta)
            {
                std::string hf_path = lstm_hf_theta_json_path();
                if (lstm_load_hf_theta(hf_path, g_hf_theta_value))
                    std::cout << "[LSTM_INFERENCE] Loaded HF theta from " << hf_path
                              << " (theta_hf=" << g_hf_theta_value
                              << ", applies to A5-A8)" << std::endl;
                else
                    std::cerr << "[LSTM_INFERENCE] WARNING: --enable_hf_theta set but "
                              << hf_path << " missing or unparseable -- A5-A8 will use "
                              << "the standard per-RSU theta instead" << std::endl;
            }

            // eq:bc_model_verify (SC.CommitModelHash): each RSU commits the
            // hash of the (shared, federated) global model it is using for
            // local inference this run. Genuinely functional now — Fix 17
            // gap 2 was that there was no live model to hash; there is now.
            std::ifstream wf(path, std::ios::binary);
            std::vector<uint8_t> raw((std::istreambuf_iterator<char>(wf)),
                                      std::istreambuf_iterator<char>());
            {   // fingerprint of the weights file in the run header, so every run records which model it used (FNV-1a 32)
                uint32_t fnv = 2166136261u; for (uint8_t b : raw) { fnv ^= b; fnv *= 16777619u; }
                char hx[16]; snprintf(hx, sizeof hx, "%08x", fnv); ev_append_cfg(std::string(" lstm_model=") + hx);
            }
            uint8_t model_hash[64];
            if (!raw.empty() && sha3_512_hash(raw.data(), raw.size(), model_hash))
            {
                for (uint32_t r = 0; r < n_rsus; r++)
                    bc_commit_model_hash((uint32_t)N_Vehicles + r, model_hash);
                std::cout << "[LSTM_INFERENCE] Committed model hash for "
                          << n_rsus << " RSUs" << std::endl;
            }
        }
        else
        {
            std::cerr << "[LSTM_INFERENCE] WARNING: " << err
                      << " -- live inference disabled for this run "
                      << "(run lstm_pipeline/src/export_weights_cpp.py first)." << std::endl;
            g_lstm_model_loaded = false;
        }
    }

    if (!training) return;

    std::string base = lstm_make_base_dir();
    for (uint32_t r = 0; r < n_rsus; r++)
    {
        std::string dir = base + "lstm_training/RSU_" + std::to_string(r) + "/";
#ifdef _WIN32
        std::string cmd = "mkdir \"" + dir + "\" 2>nul";
#else
        std::string cmd = "mkdir -p \"" + dir + "\"";
#endif
        (void)std::system(cmd.c_str());
    }
    std::cout << "[LSTM_LOGGER] Initialised for " << n_rsus << " RSUs. "
              << "Output base: " << base << "lstm_training/" << std::endl;
}

// =========================================================================
// lstm_log_rsu_cycle():
// Logs one row for RSU r to its dedicated CSV file.
//
//   r          — RSU index (0 .. N_RSUs-1)
//   rho_t      — vehicle density in RSU zone (vehicles, from linklifetimeMatrix_dsrc)
//   v_bar_t    — mean vehicle speed in RSU zone (m/s)
//   obs_delay  — mean observed hop delay this cycle (s) — eq:lstm_input δ_t
//
// Features logged (eq:lstm_input):
//   δ_t          = obs_delay
//   λ_PI,t       = Δ(g_packetin_count[rsu_sim_idx]) since last cycle
//   U_TCAM,t     = g_tcam_rule_count[rsu_sim_idx] / TCAM_CAPACITY (clamped 0–1)
//   𝟙[π_delay=⊥] = 1 if g_lstm_stark_counts[rsu_sim_idx].first  > 0 this cycle
//   𝟙[π_hop=⊥]   = 1 if g_lstm_stark_counts[rsu_sim_idx].second > 0 this cycle
//   ρ_t          = rho_t
//   v̄_t          = v_bar_t
//
// Label: is_malicious_node[active_attack_variant][rsu_sim_idx] — 1 if the RSU
//        is a confirmed attacker this cycle under the current attack variant.
// =========================================================================
// =========================================================================
// lstm_rsu_ground_truth_label():
// Ground-truth label for one RSU cycle row -- 1 if this RSU is attack-affected
// under the active variant, else 0.
//
// EXTRACTED 2026-08-06 from lstm_log_rsu_cycle()'s inline label block, with no
// behavioural change, so detector_windows.h can reuse the SAME definition of
// RSU ground truth instead of reimplementing it. That logic carries four
// hard-won fallbacks (A3/A4 victim-RSU, A2 covering-RSU, A6/A8 covering-RSU)
// whose rationale is documented inline below; duplicating them would guarantee
// the two copies drift.
//   rsu_sim_idx = N_Vehicles + r  (the RSU's global node index)
// =========================================================================
inline int lstm_rsu_ground_truth_label(uint32_t rsu_sim_idx)
{
int label = 0;
if (active_attack_variant >= 0 &&
    active_attack_variant < NUM_ATTACK_VARIANTS)
{
    label = is_malicious_node[active_attack_variant][rsu_sim_idx] ? 1 : 0;
    // ── A3/A4 truth semantics (2026-09-01) ────────────────────────────────
    // tcam_install_malicious() sets is_malicious_node[v][victim_rsu] = true
    // and NOTHING EVER CLEARS IT for variants 2/3 (only variant 1 is reset,
    // attack_declaration.h:176). So the first term above is a LATCH: once an
    // RSU has ever held a malicious entry it stays labelled positive for the
    // rest of the run, and the live scan below -- the definition this comment
    // actually describes -- is never reached for those RSUs.
    //
    // S3 fires only while an unauthorised orphan entry is CURRENTLY present.
    // Entries age out on idle/hard timeout: measured on A3 @60% seed 1, the
    // malicious footprint decays 32 RSUs (t=10) -> 16 (t>=100). The 16
    // recovered RSUs keep truth=1 while S3 correctly goes silent, which is
    // the ENTIRE false-negative population: all 298 A3 FNs are on RSUs
    // holding zero malicious entries in that window (0 are on RSUs that
    // actually held one). A latched truth against a live detector must
    // accumulate FNs -- it is structural, not a detector defect.
    //
    // With `tcam_truth_live`, variants 2/3 use ONLY the live scan. Measured:
    // A3 MCC 0.4985 -> 0.7753, DR 64.2% -> 100.0%, FN 298 -> 0, FPR
    // 15.4% -> 15.9%. Once the entries are evicted the RSU genuinely is no
    // longer under TCAM exhaustion; labelling it positive forever creates
    // windows no detector could ever catch, which is exactly the artefact
    // Supervisor Decision 4 (2026-08-21) removed for the other variants.
    //
    // Default false so every existing number reproduces byte-for-byte.
    if (tcam_truth_live && (active_attack_variant == 2 || active_attack_variant == 3))
        label = 0;   // discard the latch; the live scan below is the truth
    if (!label && (active_attack_variant == 2 || active_attack_variant == 3))
    {
        for (const auto& entry : g_tcam_table)
        {
            if (entry.node_id == rsu_sim_idx && entry.is_malicious)
            {
                label = 1;
                break;
            }
        }
    }
    // A2 (Selective Time Delay, DP — variant 1): same root cause as the
    // A3/A4 case above, missed when that fallback was added. Supervisor
    // review fix (2026-08-03).
    //
    // declare_attackers() (attack_declaration.h) picks A2 attackers from the
    // full var = N_Vehicles + N_RSUs candidate pool and sets
    // is_malicious_node[1][idx] on the attacker's OWN node index. That is
    // correct for the S1-S8 confusion matrix, which attributes detections to
    // prev_sender (itself often the attacking vehicle) -- so it must NOT be
    // changed at the declaration site. But this label indexes
    // is_malicious_node[variant][rsu_sim_idx] by RSU, so whenever the A2
    // attacker lands on a vehicle (200 of the 264 candidates) NO RSU row is
    // ever labelled 1, and every A2 training row reads label=0 for the whole
    // run even though the delay attack is firing. That is corrupted ground
    // truth, not a weak feature.
    //
    // Fix mirrors the A3/A4 "victim RSU" idea using the covering-RSU
    // attribution already used for the HF ground-truth counters: an RSU is
    // attack-affected if it currently covers (strongest DSRC link to) at
    // least one malicious A2 node. hf_gt_attribution_node() returns the node
    // itself for RSU attackers, the covering RSU for vehicle attackers, and
    // UINT32_MAX when no RSU is in range -- in which case no RSU observes
    // that attacker at this instant and correctly no row is labelled for it.
    if (!label && active_attack_variant == 1)
    {
        for (uint32_t n = 0; n < (uint32_t)var; ++n)
        {
            if (!selective_delay_malicious_nodes[n]) continue;
            if (hf_gt_attribution_node(n) == rsu_sim_idx)
            {
                label = 1;
                break;
            }
        }
    }
    // A6 (variant 5, active HF DP) and A8 (variant 7, passive HF DP):
    // identical root cause to the A2 case above. Supervisor-approved
    // 2026-08-04, scoped to these two variants ONLY.
    //
    // hf_declare_malicious_rsus() draws mal_node from a pool that for DP
    // variants is "RSUs + intermediate vehicle relays" (hf_attack_helper.h
    // :417) and sets is_malicious_node[variant][mal_node] on that node's own
    // index (hf_attack_helper.h:653). When the draw lands on a vehicle, no
    // RSU row is ever labelled 1 even though the attack is firing.
    //
    // This was structurally masked in earlier verification: at p=100% the
    // entire on-path pool is compromised, so every RSU is directly malicious
    // and the fallback is never needed. The bug only appears below 100%.
    //
    // NOT extended to A5 (variant 4) or A7 (variant 6): those are
    // control-plane variants whose attacker pool is RSUs/controllers, never
    // vehicles, so the vehicle-orphaning case cannot arise for them.
    //
    // Note this is the LABEL. The hf_gt_attribution_node() calls already
    // present in routing.cc (~121709 / ~121793) fix the FEATURE counters
    // (r_anom, hf_send_gt, the ZKP counters) and never touch the label.
    if (!label && (active_attack_variant == 5 || active_attack_variant == 7))
    {
        const bool* mal = (active_attack_variant == 5)
                            ? active_hf_malicious_nodes
                            : passive_hf_malicious_nodes;
        // MEASURED (2026-08-04, supervisor-confirmed scope call (a)): this
        // fallback is CORRECT BUT INERT for A6/A8 in the current attacker
        // model, and that is expected -- do not "fix" it by widening scope.
        // Instrumented across two runs (p=40 %: 67 malicious vehicles;
        // p=20 %: 24), the covering-RSU lookup resolved 91/91 with ZERO
        // unmapped, but in every case the covering RSU was already directly
        // malicious, so the fallback never changed a label.
        // Cause: A6/A8 draw attackers from the ON-PATH pool
        // (hf_attack_helper.h:417), which structurally places malicious
        // vehicle relays inside on-path RSU zones -- and those RSUs are
        // themselves in the draw. Lowering the attack percentage shrinks
        // both sets together rather than decoupling them. Physically
        // necessary: an off-path node never handles the traffic it would
        // have to duplicate.
        // Contrast A2 above, which draws from the full 264-node pool
        // uniformly -- there the identical fallback moved 38 -> 54 RSUs.
        // Kept as defensive code: it costs one pass over total_size per
        // logged cycle and would matter immediately if attacker selection
        // ever stops being on-path constrained.
        for (uint32_t n = 0; n < (uint32_t)total_size; ++n)
        {
            if (!mal[n]) continue;
            if (hf_gt_attribution_node(n) == rsu_sim_idx)
            {
                label = 1;
                break;
            }
        }
    }
}
    return label;
}

inline void lstm_log_rsu_cycle(uint32_t r,
                                double   rho_t,
                                double   v_bar_t,
                                double   obs_delay,        // Fix 3: now max, not mean, per-cycle hop delay
                                bool     obs_exceeded_dmax) // Fix 3: new 11th feature
{
    if (!g_lstm_logger_ready)   return;
    if (r >= g_lstm_prev_slowpath.size()) return;
    // Live inference (main.tex sec:fed_lstm) is independent of --training
    // (which only controls whether this run COLLECTS new training data) —
    // an evaluation-only run can still load and run an already-trained
    // model. Nothing else in this function has anything to do if neither
    // is active (the overwhelmingly common case: enable_lstm_inference
    // defaults false, so this is exactly the prior `if (!training) return`
    // behavior for every existing run/script).
    const bool do_training_log = training;
    const bool do_inference    = enable_lstm_inference && g_lstm_model_loaded;
    if (!do_training_log && !do_inference) return;

    const uint32_t rsu_sim_idx = (uint32_t)N_Vehicles + r;

    // ── Feature 2: λ_PI — Δ PACKET_IN (table-miss) hits since last cycle.
    // g_packetin_count, not g_slowpath_hit_count — see HANDOVER_2026-08-07.md
    // §5 / the comment above g_lstm_prev_slowpath's declaration for why.
    int cur_slow  = g_packetin_count[rsu_sim_idx];
    double lam_PI = (double)(cur_slow - g_lstm_prev_slowpath[r]);
    if (lam_PI < 0.0) lam_PI = 0.0;    // guard: counter reset between cycles
    g_lstm_prev_slowpath[r] = cur_slow;

    // ── Feature 3: U_TCAM — current rule utilisation (0.0 – 1.0)
    // Uses the single shared TCAM_CAPACITY constant (routing.cc) — was a
    // locally-hardcoded `tcam_hw=256` shadow constant before 2026-07-13.
    double U_TCAM = (double)g_tcam_rule_count[rsu_sim_idx] / (double)TCAM_CAPACITY;
    if (U_TCAM > 1.0) U_TCAM = 1.0;

    // ── Feature 8 (new): R_anom — per-RSU unauthorized-reception rate
    // (eq:feat_ranom). Δ(g_lstm_ranom_count[rsu_sim_idx]) since last cycle,
    // same delta-of-a-cumulative-counter pattern as λ_PI above (NOT the
    // "> 0 ever" latch pattern zkp_delay_fail/zkp_hop_fail use below) — this
    // is what makes it a genuine per-window rate matching "per unit time W"
    // in the equation. Window W = 1 cycle = 1s here, so the raw delta IS
    // already the rate (no /W division needed).
    double R_anom = 0.0;
    {
        auto it = g_lstm_ranom_count.find(rsu_sim_idx);
        uint32_t cur_ranom = (it != g_lstm_ranom_count.end()) ? it->second : 0;
        uint32_t prev_ranom = (r < g_lstm_prev_ranom.size()) ? g_lstm_prev_ranom[r] : 0;
        R_anom = (cur_ranom >= prev_ranom) ? (double)(cur_ranom - prev_ranom) : 0.0;
        // Round 8 D_div smoke test: emit the proposed feature's value beside
        // R_anom for the same RSU/cycle, so criteria (a) spread across RSUs,
        // (b) zero under benign, and (c) correlation with R_anom are all
        // checkable from one log. Diagnostic only -- changes no feature.
        //
        // Snapshot-then-clear, ONCE per cycle, for the same reason the D_div
        // accumulators above do it: lstm_log_rsu_cycle() runs once per RSU
        // inside one cycle, so clearing on each call would leave RSU 0 with the
        // whole cycle's data and RSUs 1..63 with nothing.
        if (ddiv_smoke_test || lstm_ddiv_atp_per_rsu) {
            const int _cyc = (int)(data_gathering_cycle_number - 1.0);
            if (_cyc != g_ddiv_smoke_cycle_cached) {
                g_ddiv_smoke_counts_cached.clear();
                for (auto const& kv : g_ddiv_smoke_reached)
                    g_ddiv_smoke_counts_cached[kv.first] = ddiv_smoke_count(kv.first);
                g_ddiv_smoke_cycle_cached = _cyc;
                g_ddiv_smoke_reached.clear();
                g_ddiv_smoke_auth.clear();
            }
            auto _it = g_ddiv_smoke_counts_cached.find(rsu_sim_idx);
            if (ddiv_smoke_test)
            std::cout << "[DDIV-SMOKE] cycle=" << _cyc
                      << " rsu=" << rsu_sim_idx
                      << " n_anom_src="
                      << (_it != g_ddiv_smoke_counts_cached.end() ? _it->second : 0u)
                      << " r_anom=" << R_anom
                      << std::endl;
        }
        if (r < g_lstm_prev_ranom.size()) g_lstm_prev_ranom[r] = cur_ranom;
        // NOTE: the Decision 2 rule latch is deliberately NOT published here.
        // This function early-returns when neither --training nor
        // --enable_lstm_inference is set, so a latch written at this point
        // would silently stay zero in exactly the ablation configs that need
        // it. It is computed in routing.cc's per-RSU loop instead, from the
        // same g_lstm_ranom_count counter but with its own prev-value array.
    }

    // ── hf_send_gt (label-only, NOT a model feature — Issue 1 fix,
    // 2026-08-02): Δ(g_lstm_hf_sendgt_count[rsu_sim_idx]) since last cycle,
    // same delta pattern as R_anom above but from the send/scheduling-side
    // counter (crypto_layer.h). Logged as a separate CSV column so
    // preprocessor.py can build the A5-A8 ground-truth window label from
    // this instead of from r_anom, which is also fed to the LSTM as input
    // feature #10 — reusing r_anom for both let the model trivially recover
    // the label from its own input.
    double HF_SendGT = 0.0;
    {
        auto it = g_lstm_hf_sendgt_count.find(rsu_sim_idx);
        uint32_t cur_sgt = (it != g_lstm_hf_sendgt_count.end()) ? it->second : 0;
        uint32_t prev_sgt = (r < g_lstm_prev_hf_sendgt.size()) ? g_lstm_prev_hf_sendgt[r] : 0;
        HF_SendGT = (cur_sgt >= prev_sgt) ? (double)(cur_sgt - prev_sgt) : 0.0;
        if (r < g_lstm_prev_hf_sendgt.size()) g_lstm_prev_hf_sendgt[r] = cur_sgt;
    }

    // ── std_send_gt (label-only, NOT a model feature -- Fix 2,
    // supervisor-approved 2026-08-25): Δ(g_lstm_std_sendgt_count[rsu_sim_idx])
    // since last cycle, same delta pattern as hf_send_gt above but from the
    // A1/A2 send/scheduling-side counter (crypto_layer.h). Logged as a
    // separate CSV column so a rescoring pass can build the A1/A2
    // ground-truth window label from this instead of from delta_t_exceeded
    // (banned as an input feature, supervisor Fix 3) or the sticky
    // g_s1_gt_delay_exceeded/g_s2_gt_delay_exceeded node-level latches
    // (neither is a per-window signal).
    double STD_SendGT = 0.0;
    {
        auto it = g_lstm_std_sendgt_count.find(rsu_sim_idx);
        uint32_t cur_sgt = (it != g_lstm_std_sendgt_count.end()) ? it->second : 0;
        uint32_t prev_sgt = (r < g_lstm_prev_std_sendgt.size()) ? g_lstm_prev_std_sendgt[r] : 0;
        STD_SendGT = (cur_sgt >= prev_sgt) ? (double)(cur_sgt - prev_sgt) : 0.0;
        if (r < g_lstm_prev_std_sendgt.size()) g_lstm_prev_std_sendgt[r] = cur_sgt;
    }

    // ── tcam_send_gt (label-only, A3/A4 injection-side ground truth,
    // 2026-08-28): delta of g_lstm_tcam_sendgt_count for this VICTIM RSU since
    // last cycle. Closes the gap that left A3/A4 with no leak-free label at
    // all -- see g_lstm_tcam_sendgt_count (crypto_layer.h).
    double TCAM_SendGT = 0.0;
    {
        auto it = g_lstm_tcam_sendgt_count.find(rsu_sim_idx);
        uint32_t cur_tg = (it != g_lstm_tcam_sendgt_count.end()) ? it->second : 0;
        uint32_t prev_tg = (r < g_lstm_prev_tcam_sendgt.size()) ? g_lstm_prev_tcam_sendgt[r] : 0;
        TCAM_SendGT = (cur_tg >= prev_tg) ? (double)(cur_tg - prev_tg) : 0.0;
        if (r < g_lstm_prev_tcam_sendgt.size()) g_lstm_prev_tcam_sendgt[r] = cur_tg;
    }

    // ── ev_label (label-only, NOT a model feature; supervisor 2026-10-09): the EVENT / STATE label, defined exactly like
    // scripts/event_scorer.py. A1/A2: an attack-conforming delay was injected at this RSU in this cycle (std_send_gt > 0).
    // A5-A8: a hidden duplicate was scheduled by/at this RSU in this cycle (hf_send_gt > 0). A3/A4: this RSU holds >= 1
    // attacker-injected TCAM entry NOW (state; the preprocessor fills the gap between the first and last such cycle).
    // Replaces the latched lstm_rsu_ground_truth_label ('label' column) as the training label.
    int EV_LABEL = 0;
    if (active_attack_variant == 0 || active_attack_variant == 1)        EV_LABEL = (STD_SendGT > 0.0) ? 1 : 0;
    else if (active_attack_variant >= 4 && active_attack_variant <= 7)  EV_LABEL = (HF_SendGT  > 0.0) ? 1 : 0;
    else if (active_attack_variant == 2 || active_attack_variant == 3)
    {
        for (const auto& _e : g_tcam_table)
            if (_e.is_malicious && _e.node_id == rsu_sim_idx) { EV_LABEL = 1; break; }
    }

    // ── Features 9 & 10: D_div, A_tp (eq:feat_ddiv, eq:feat_atp; corrected
    // 2026-07-28 per main.tex:5783-5794). Both are computed from dedicated
    // local delivery counters populated at the MacRx receive sites in
    // routing.cc (g_lstm_flow0_dest_set, g_lstm_flow0_total_delivery_count,
    // g_lstm_flow0_legit_count — all crypto_layer.h) — independent of
    // R_anom's blockchain-receipt-log source, as the spec requires.
    //
    // legit_this_cycle: Δ(g_lstm_flow0_legit_count) since last cycle,
    // computed ONCE per cycle (see g_lstm_flow0_legit_cycle_cached's
    // declaration above for why) — flow 0's legit final-delivery count
    // this window, the A_tp "authorized" numerator.
    //
    // g_lstm_ddiv_count_cached/g_lstm_total_delivery_cached: snapshotted
    // and reset in the same once-per-cycle block, for the same reason
    // (global, not per-RSU, accumulators — see their declaration above).
    int cur_cycle_num = (int)(data_gathering_cycle_number - 1.0);
    if (cur_cycle_num != g_lstm_flow0_legit_cycle_cached)
    {
        uint32_t cur_legit = g_lstm_flow0_legit_count;
        g_lstm_flow0_legit_delta_cached = (cur_legit >= g_lstm_prev_flow0_legit)
            ? (double)(cur_legit - g_lstm_prev_flow0_legit) : 0.0;
        g_lstm_prev_flow0_legit = cur_legit;
        g_lstm_flow0_legit_cycle_cached = cur_cycle_num;

        g_lstm_ddiv_count_cached     = (uint32_t)g_lstm_flow0_dest_set.size();
        g_lstm_total_delivery_cached = g_lstm_flow0_total_delivery_count;
        g_lstm_flow0_dest_set.clear();
        g_lstm_flow0_total_delivery_count = 0;

        // Item 3 (2026-09-05): same snapshot-then-clear for the per-RSU maps.
        if (lstm_ddiv_atp_per_rsu) {
            g_lstm_ddiv_by_rsu_cached.clear();
            for (auto const& kv : g_lstm_flow0_dest_set_by_rsu)
                g_lstm_ddiv_by_rsu_cached[kv.first] = (uint32_t)kv.second.size();
            g_lstm_total_delivery_by_rsu_cached = g_lstm_flow0_total_delivery_by_rsu;
            g_lstm_legit_by_rsu_cached          = g_lstm_flow0_legit_by_rsu;
            g_lstm_flow0_dest_set_by_rsu.clear();
            g_lstm_flow0_total_delivery_by_rsu.clear();
            g_lstm_flow0_legit_by_rsu.clear();
        }
    }
    double legit_this_cycle = g_lstm_flow0_legit_delta_cached;

    // D_div = |{distinct destinations reached}| / |P(v,.)|, |P(v,.)|=1 in
    // this sim (flow 0 has exactly one authorized destination at any
    // instant — HF only ever targets this one demanding flow). No traffic
    // this window -> default to the "no attack" resting value 1.0 (matches
    // the historical CSV migration default for this column, see
    // lstm_migrate_stale_header() above), not 0 (0 would misleadingly read
    // as "zero distinct destinations reached", not "no traffic").
    double D_div = (g_lstm_total_delivery_cached > 0)
                   ? (double)g_lstm_ddiv_count_cached
                   : 1.0;
    // A_tp = authorized deliveries / total deliveries this window.
    double A_tp  = (g_lstm_total_delivery_cached > 0)
                   ? (legit_this_cycle / (double)g_lstm_total_delivery_cached)
                   : 1.0;   // no traffic this cycle -> default "fully authorized"

    // Item 3 (2026-09-05): spec-conformant per-RSU values. Same resting default
    // of 1.0 when THIS RSU relayed no flow-0 traffic this cycle, so the benign
    // baseline is unchanged and only the cross-RSU constancy goes away. Reading
    // from the per-cycle snapshot keeps every RSU in a cycle consistent.
    if (lstm_ddiv_atp_per_rsu) {
        auto _it_tot = g_lstm_total_delivery_by_rsu_cached.find(rsu_sim_idx);
        uint32_t _tot = (_it_tot != g_lstm_total_delivery_by_rsu_cached.end())
                        ? _it_tot->second : 0u;
        if (_tot > 0) {
            auto _it_lg = g_lstm_legit_by_rsu_cached.find(rsu_sim_idx);
            // Round 8 item 3: the RICHER D_div the supervisor approved --
            // N_div(r) = #{source vehicles at r whose reached-destination set
            // exceeds their authorized set}, not |destinations at r|. The
            // simple form reduced to 1 + 1[r_anom > 0]; this one separates
            // one loud attacker from several quiet ones, which r_anom conflates.
            auto _it_nd = g_ddiv_smoke_counts_cached.find(rsu_sim_idx);
            D_div = (_it_nd != g_ddiv_smoke_counts_cached.end())
                    ? (double)_it_nd->second : 0.0;
            A_tp  = ((_it_lg != g_lstm_legit_by_rsu_cached.end())
                    ? (double)_it_lg->second : 0.0) / (double)_tot;
        } else {
            D_div = 1.0;
            A_tp  = 1.0;
        }
    }

    // ── Features 4 & 5: ZKP failure indicators (binary {0, 1})
    int zkp_delay_fail = 0;
    int zkp_hop_fail   = 0;
    {
        auto it = g_lstm_stark_counts.find(rsu_sim_idx);
        if (it != g_lstm_stark_counts.end())
        {
            zkp_delay_fail = (it->second.first  > 0) ? 1 : 0;
            zkp_hop_fail   = (it->second.second > 0) ? 1 : 0;
        }
    }

    // ── Feature 6 (new): rule-engine → LSTM escalation flag this cycle
    // (main.tex §5039/5307, D_OBU escalation — see header comment above).
    // Read-then-reset: counts escalation events delivered to this RSU since
    // the last time this function logged a row for it.
    int escalated = 0;
    if (r < g_lstm_escalation_count.size())
    {
        escalated = (g_lstm_escalation_count[r] > 0) ? 1 : 0;
        g_lstm_escalation_count[r] = 0;
    }

    // ── Live in-sim LSTM inference (main.tex sec:fed_lstm), independent of
    // --training. Maintains a per-RSU sliding window of NORMALISED feature
    // vectors (mglstm::lstm_normalize_features — the model was trained on
    // Z-scored input and produces meaningless scores on raw features).
    // Once the window has LSTM_WINDOW entries (bootstrap complete, main.tex
    // §5039's "initial 10s window"), runs the forward pass every cycle
    // ("continuous re-evaluation... buffer shifts by one step each 1s
    // cycle"). g_lstm_last_dlstm[]/g_lstm_last_score[] set here ARE read
    // live by lrad.h (flag_LSTM, OR'd into D_RSU per alg:lrad_rsu) — this
    // is not logging-only (see docs/LSTM_LIVE_INTEGRATION_STATUS.md,
    // 2026-07-27, correcting this comment's previous claim otherwise).
    if (do_inference)
    {
        // Fix 3 (supervisor, 2026-08-14): obs_delay is now the per-cycle MAX
        // hop delay (was mean); obs_exceeded_dmax is the new 11th feature,
        // 1[exists p in this cycle's packets : delta_p > Delta_max]. This
        // vector's length must match the loaded model's mean/std (N_FEATURES,
        // lstm_normalize_features) -- a model trained on the OLD 10-feature
        // eq:lstm_input will mismatch here until retrained and re-exported
        // (see lstm_pipeline/src/export_weights_cpp.py). Bounds-checked
        // below rather than silently truncating/misaligning.
        // Log1p-transform d_div/a_tp/r_anom (2026-08-20), matching
        // preprocessor.py exactly -- same reasoning, same three features:
        // all constant in benign data (zero variance, hitting the scaler's
        // std=1.0 fallback), with an attack-side raw range large enough
        // (r_anom up to 1155, measured) that untransformed values dwarf
        // every other feature's contribution to the reconstruction score
        // and make theta comparisons meaningless. Training and inference
        // MUST apply the identical transform or the model sees a input
        // distribution it was never calibrated against.
        std::vector<float> raw_feat = {
            (float)obs_delay, (float)lam_PI, (float)U_TCAM,
            (float)zkp_delay_fail, (float)zkp_hop_fail,
            (float)rho_t, (float)v_bar_t,
            std::log1p((float)D_div > 0.0f ? (float)D_div : 0.0f),
            std::log1p((float)A_tp > 0.0f ? (float)A_tp : 0.0f),
            std::log1p((float)R_anom > 0.0f ? (float)R_anom : 0.0f),
            (float)(obs_exceeded_dmax ? 1.0 : 0.0)
        };
        if (CRYPTO_DEBUG_LOG)
            std::cout << "[LSTM_RAWFEAT] rsu=" << r
                      << " obs_delay=" << obs_delay << " lam_PI=" << lam_PI
                      << " U_TCAM=" << U_TCAM << " zkp_delay=" << zkp_delay_fail
                      << " zkp_hop=" << zkp_hop_fail << " rho=" << rho_t
                      << " v_bar=" << v_bar_t << " D_div=" << D_div
                      << " A_tp=" << A_tp << " R_anom=" << R_anom
                      << " dmax_exceed=" << obs_exceeded_dmax << std::endl;
        if (r < g_vbar_hist.size()) { g_vbar_hist[r].push_back(rho_t > 0 ? v_bar_t : -1.0); while ((int)g_vbar_hist[r].size() > LSTM_WINDOW) g_vbar_hist[r].pop_front(); }   // audit: speed-aware cut-off; -1 = no vehicle in coverage (v_bar is then a 14 m/s placeholder)
        std::vector<float> norm_feat = mglstm::lstm_normalize_features(g_lstm_model, raw_feat);

        auto& win = g_lstm_rsu_window[r];
        win.push_back(norm_feat);
        if ((int)win.size() > LSTM_WINDOW)
            win.erase(win.begin());  // slide: drop oldest

        if ((int)win.size() == LSTM_WINDOW)
        {
            float score = g_nolstm_mode ? 0.0f : mglstm::lstm_forward_and_score(g_lstm_model, win);
            float theta_used = 0.0f;
            const bool use_cls = enable_lstm_cls && g_lstm_model.has_cls;
            // active_attack_variant 4-7 == attack_number 5-8 (HF variants).
            // g_hf_theta_value stays -1.0f (== "no override") unless
            // --enable_hf_theta was passed AND hf_theta.json loaded
            // successfully at init -- see lstm_logger_init() above.
            bool is_hf_variant = active_attack_variant >= 4 && active_attack_variant <= 7;
            float hf_override = (enable_hf_theta && is_hf_variant) ? g_hf_theta_value : -1.0f;
            bool  d_lstm;
            if (g_nolstm_mode)
            {
                // No-LSTM substitute: flagged if ANY single feature of the current cycle exceeds its global benign 99th percentile.
                lstm_load_feat_p99();
                bool ex = false;
                for (size_t fi = 0; fi < raw_feat.size() && fi < g_feat_p99.size(); ++fi) if (raw_feat[fi] > g_feat_p99[fi]) ex = true;
                d_lstm = ex; score = ex ? 1.0f : 0.0f; theta_used = 0.5f;
            }
            else if (use_cls)
            {
                // One encoder pass, read out through fc_cls instead of the
                // decoder: P(attack) vs the per-RSU cut-off. eq:theta_adapt's
                // warm-up widening is a reconstruction-error concept and does
                // not apply to a calibrated probability, so it is skipped here.
                const float p_atk = mglstm::lstm_cls_prob(
                        g_lstm_model, mglstm::lstm_encode(g_lstm_model, win));
                theta_used = lstm_cls_theta_for(r);
                score  = p_atk;                 // logged column becomes P(attack)
                d_lstm = p_atk > theta_used;
            }
            else
            {
                d_lstm = mglstm::lstm_detect(g_lstm_model, r, score,
                                             ns3::Simulator::Now().GetSeconds(),
                                             &theta_used, hf_override);
            }
            g_lstm_last_score[r] = score;
            g_lstm_last_dlstm[r] = d_lstm;
            // Fix 2: high-confidence tier against the SAME effective theta
            // lstm_detect() just decided d_lstm against (post warm-up
            // adaptation), not the raw base theta.
            // theta_used is deliberately NOT consulted here any more: the tier's
            // whole defect was being scaled by it. See LSTM_HC_THETA above.
            (void)theta_used;
            // Round 11: the classifier path's score is P(attack) in [0,1], which
            // LSTM_HC_THETA (reconstruction scale) can never be reached by.
            g_lstm_high_confidence[r] = d_lstm &&
                (score > (use_cls ? LSTM_HC_THETA_CLS : LSTM_HC_THETA));
            // audit 2026-10-17 (--audit_lstm_rule, default 0 = unchanged): 1 = head only (P(attack) > per-RSU theta), 2 = bar only (reconstruction
            // error > LSTM_HC_THETA), 3 = head OR bar. The chosen rule IS the LSTM decision: d_lstm and the high-confidence tier both carry it, so
            // every consumer in lrad.h (D_RSU term, ev alarm, confusion latch) sees the same decision whatever --enable_lstm_cls says.
            if (g_audit_lstm_rule >= 1 && g_audit_lstm_rule <= 3 && !g_nolstm_mode && g_lstm_model.has_cls)
            {
                const float hc = g_audit_lstm_hc_theta > 0.0 ? (float)g_audit_lstm_hc_theta : LSTM_HC_THETA;
                const float recon = mglstm::lstm_forward_and_score(g_lstm_model, win);
                const float p_atk = mglstm::lstm_cls_prob(g_lstm_model, mglstm::lstm_encode(g_lstm_model, win));
                const float th_k = lstm_cls_theta_for(r);
                const bool head = p_atk > th_k, bar = recon > hc;
                d_lstm = (g_audit_lstm_rule == 1) ? head : (g_audit_lstm_rule == 2) ? bar : (head || bar);
                g_lstm_last_score[r] = (g_audit_lstm_rule == 1) ? p_atk : recon;
                g_lstm_last_dlstm[r] = d_lstm;
                g_lstm_high_confidence[r] = d_lstm;
            }
            if (CRYPTO_DEBUG_LOG)
            {
                std::cout << "[LSTM_INFER] rsu=" << r << " score=" << score
                          << " theta=" << theta_used << " D_LSTM=" << (d_lstm ? 1 : 0)
                          << " high_conf=" << (g_lstm_high_confidence[r] ? 1 : 0) << std::endl;
            }
        }
    }

    if (!do_training_log) return;

    // ── Label (ground truth) — see lstm_rsu_ground_truth_label() above.
    int label = lstm_rsu_ground_truth_label(rsu_sim_idx);

    // ── File path: lstm_training/RSU_{r}/Attack{N}_{pct}[_d{X}ms]_seed{S}.csv
    // attack_v (local variable name, holds the same value the rest of the
    // codebase calls N) maps internal variant index (-1=benign→0, 0→1,
    // 1→2, ...) to the proposal's attack number (0=benign, 1–8=attacks).
    // Matches the same Attack{N}_{pct}[_d{X}ms]_seed{S} shape MOBIGUARD/TAP/
    // FADE/bc_*/g_sim_tag all use. g_delay_suffix is only ever non-empty
    // for attack_v 1/2 (Selective Time Delay), same gating as everywhere
    // else that uses it.
    int attack_v = (active_attack_variant < 0) ? 0 : (active_attack_variant + 1);
    std::string base = lstm_make_base_dir();
    std::string path = base
        + "lstm_training/RSU_" + std::to_string(r) + "/Attack"
        + std::to_string(attack_v)
        + "_" + std::to_string(attack_percentage)
        + g_delay_suffix
        + "_seed" + std::to_string(sim_seed)
        + (g_run_tag.empty() ? "" : "_" + g_run_tag)
        + ".csv";

    lstm_migrate_stale_header(path);   // Fix 20 — no-op if already current/new

    std::ofstream f(path, std::ios::app);
    if (!f.is_open())
    {
        std::cerr << "[LSTM_LOGGER] WARNING: cannot open " << path << std::endl;
        return;
    }

    // Write header only when the file is newly created (empty).
    if (f.tellp() == 0)
    {
        f << LSTM_CSV_HEADER << "\n";
    }

    int cycle = (int)(data_gathering_cycle_number - 1.0);
    f << cycle
      << "," << r
      << "," << obs_delay
      << "," << lam_PI
      << "," << U_TCAM
      << "," << zkp_delay_fail
      << "," << zkp_hop_fail
      << "," << rho_t
      << "," << v_bar_t
      << "," << D_div
      << "," << A_tp
      << "," << R_anom
      << "," << escalated
      << "," << label
      << "," << g_lstm_last_score[r]
      << "," << (g_lstm_last_dlstm[r] ? 1 : 0)
      << "," << HF_SendGT
      << "," << (obs_exceeded_dmax ? 1 : 0)
      << "," << STD_SendGT
      << "," << TCAM_SendGT
      << "," << EV_LABEL
      << "\n";
    f.close();
}

#endif // LSTM_LOGGER_H
