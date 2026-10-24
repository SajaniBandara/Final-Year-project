#ifndef S2_DETECTION_H
#define S2_DETECTION_H

// See s1_detection.h — same DETECTION_DEBUG_LOG gating convention.
static bool DETECTION_DEBUG_LOG_S2 = false; // set true to log every S2 evaluation (spammy)

// =========================================================================
// s2_detection.h — MOBIGUARD Signature S2 Detection
//
// Implements Signature S2 (Selective Time Delay, Data Plane) from the
// proposal, as defined in Equation 3.5.
//
// S2 (Attack 2 — Selective Time Delay, Data Plane):
//   t_recv_{u+1} − t_fwd_u > Δ_max  ∧  π_delay(u) = ⊥
//   Eq. 3.5, §1632–1648
//   t_fwd_u is the forwarding node's CLAIMED timestamp (t_claimed_packet),
//   per thesis §1637. Δ_max = 50 ms (proposal §3463).
//
// DESIGN NOTE:
//   This header is included inside routing.cc AFTER all global variables
//   have been declared, so it reads globals directly without externs (same
//   pattern as tap_detection.h and s1_detection.h). Do not include it
//   before the global declarations.
//
// INDEPENDENCE:
//   S2 has no individual master-enable flag — gated solely by
//   enable_lrad_rsu (AB1, lrad.h) via s2_detect_packet()'s only call site
//   inside lrad_rsu(). No per-signature toggle is specified anywhere in
//   main.tex; removed 2026-07-09.
// =========================================================================

#include <iostream>
#include <cmath>
#include <fstream>
#include "ns3/simulator.h"

using namespace ns3;
using namespace std;

// S2 threshold Δ_max (seconds).
// Proposal §3463 + simulation table: "Hop-delay detection threshold = 50 ms".
// CLI-settable (--s2_delta_max) so S2's threshold gets the same benign-percentile
// recalibration as TAP/SFTO (SOTA fairness). Default 0.050 (proposal value) unchanged.
double S2_DELTA_MAX = 0.050; // 50 ms
bool   g_s2_calib_dump = false; // --s2_calib_dump: dump benign hop_delay for p99 recal

// =========================================================================
// s2_detect_packet():
// Evaluates Signature S2 for one packet at one intermediate hop (Eq. 3.5).
//
// Returns true when BOTH hold:
//   1. t_recv_{u+1} − t_fwd_u > Δ_max      [hop-delay threshold violation]
//   2. π_delay(u) = ⊥                       [ZKP timing proof failure]
//
// The ZKP second conjunction is inferred from the threshold violation in
// simulation (the delay itself would cause the STARK timing proof to fail).
//
//   sender_sim_index — node index of the forwarding node (u)
//   t_recv_now       — reception time at the next hop (seconds)
//   is_safety_crit   — Priority(p) = HIGH
//   current_hop      — receiving node ID (for logging)
//   packet_id        — packet ID (for logging)
//   flow_id          — flow ID (for logging)
// =========================================================================

// -------------------------------------------------------------------------
// s2_latch_ground_truth():
// A2's event-gated ground truth — "did sender's hop delay genuinely exceed
// Δ_max on a safety-critical packet" — latched into g_s2_gt_delay_exceeded[].
//
// This is the SAME condition as the Issue-5 latch inside s2_detect_packet()
// below, factored out so it can also run from a site that is NOT behind
// enable_lrad_rsu. s2_detect_packet()'s only caller is lrad_rsu(), which
// early-returns when the RSU engine is off (AB1-A, and the TAP/FADE baseline
// isolation runs). That zeroed g_s2_gt_delay_exceeded[], making
// calculate_tap_security_metrics() (tap_detection.h) score A2 with an
// all-benign ground truth: TP+FN=0 every cycle. lrad_rsu() now calls this
// BEFORE its enable_lrad_rsu gate, so the ground truth is populated in every
// config. Latch only (no STARK proof, no record_detection_event, no logging)
// — pure measurement, safe to call unconditionally on the RSU receive path.
// -------------------------------------------------------------------------
inline void s2_latch_ground_truth(uint32_t sender_sim_index,
                                  double   t_recv_now,
                                  bool     is_safety_crit,
                                  uint32_t packet_id,
                                  uint32_t flow_id)
{
    if (sender_sim_index >= (uint32_t)var) return;
    if (packet_id >= (uint32_t)(Flow_size + 2)) return;
    if (!is_safety_crit) return;

    double t_fwd_by_sender = claimed_forward_timestamp(sender_sim_index, flow_id, packet_id);
    if (t_fwd_by_sender <= 0.0) return;

    double t_fwd_anchored = t_fwd_by_sender - node_clock_offset(sender_sim_index);
    double hop_delay = t_recv_now - t_fwd_anchored;

    if (hop_delay > (g_delta_max_rsu > 0.0 ? dmax_for(sender_sim_index) : S2_DELTA_MAX) && sender_sim_index < (uint32_t)total_size)
        g_s2_gt_delay_exceeded[sender_sim_index] = true;
}

inline bool s2_detect_packet(uint32_t sender_sim_index,
                              double   t_recv_now,
                              bool     is_safety_crit,
                              uint32_t current_hop,
                              uint32_t packet_id,
                              uint32_t flow_id)
{
    if (sender_sim_index >= (uint32_t)var) return false;
    if (packet_id >= (uint32_t)(Flow_size + 2)) return false;

    // Condition 2 conjunction: safety-critical packets only (Eq. 3.5).
    if (!is_safety_crit) return false;

    // t_fwd_u = claimed forwarding timestamp (before any attack buffering).
    // Per thesis §1637: "the forwarding node's claimed timestamp."
    // Using t_claimed_packet ensures hop_delay = attack_delay + propagation,
    // correctly exceeding Δ_max for malicious nodes.
    double t_fwd_by_sender = claimed_forward_timestamp(sender_sim_index, flow_id, packet_id);
    if (t_fwd_by_sender <= 0.0) return false;

    // eq:delay_updated — t_fwd_by_sender is the sender's own (possibly
    // Byzantine-compromised) clock reading (node_local_time(), M9
    // TIME_REF_F_BAD/TIME_REF_DELTA_ATTACK); anchor it using the sender's
    // known offset before computing the hop delay, so a compromised sender
    // cannot inflate its own claim to hide a real delay from THIS signature's
    // own detection decision (see docs/METRICS_DEVIATIONS_FROM_PROPOSAL.md —
    // this correction was originally missed here, fixed on re-audit).
    double t_fwd_anchored = t_fwd_by_sender - node_clock_offset(sender_sim_index);
    double hop_delay = t_recv_now - t_fwd_anchored;

    // Recalibration: dump hop_delay on a benign run -> S2 threshold = its p99.
    if (g_s2_calib_dump && hop_delay > 0.0)
    {
        // Columns: hop_delay(s), sender(link source), receiver(link dest), flow_id
        // — lets us assess whether benign hop-delay baselines vary by link/hop
        // (supervisor S2 conditional), i.e. whether per-link calibration is
        // warranted the way per-RSU S4 calibration is.
        static std::ofstream _s2dump(std::string("/home/sdvn_hidden_attacks/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing/s2_hopdelay_dump") + g_sim_tag + ".csv", std::ios::trunc);   // audit: one file per run (was shared + appended)
        _s2dump << hop_delay << "," << sender_sim_index << "," << current_hop
                << "," << flow_id << "\n";
    }

    // Eq. 3.5 — Conjunction 1: t_recv_{u+1} − t_fwd_u > Δ_max
    bool delay_exceeds = (hop_delay > (g_delta_max_rsu > 0.0 ? dmax_for(sender_sim_index) : S2_DELTA_MAX));   // audit 2026-10-23: per hop type

    // Issue 5 fix (2026-08-02) -- see g_s1_gt_delay_exceeded's comment
    // (s1_detection.h) for the full rationale; same pattern here, latched
    // independently of the ZKP conjunct below.
    if (delay_exceeds && sender_sim_index < (uint32_t)total_size)
        g_s2_gt_delay_exceeded[sender_sim_index] = true;

    // Eq. 3.5 — Conjunction 2: π_delay(u) = ⊥  (eq:stark_delay_verify)
    // Must use the same anchored timestamp as hop_delay above — otherwise a
    // compromised sender's offset would make delay_exceeds and zkp_proof_fails
    // disagree (STARK's own internal threshold re-check would see the raw,
    // deceptively-small interval and could pass even when the anchored
    // hop_delay correctly flags a violation), silently suppressing S2.
    const double _bound = (g_delta_max_rsu > 0.0) ? dmax_for(sender_sim_index) : -1.0;   // audit 2026-10-23: per hop type (-1 = STARK_DELTA_MAX)
    StarkTimingProof proof = stark_prove_timing(t_fwd_anchored, t_recv_now,
                                                (uint32_t)packet_id, _bound);
    bool zkp_proof_fails   = !stark_verify_timing(proof, t_fwd_anchored, t_recv_now, current_hop, _bound);

    if (DETECTION_DEBUG_LOG_S2)
        cout << "[S2] sender=" << sender_sim_index
             << " receiver=" << current_hop
             << " flow=" << flow_id
             << " pkt=" << packet_id
             << " hop_delay=" << hop_delay * 1000.0 << "ms"
             << " Δ_max=" << S2_DELTA_MAX * 1000.0 << "ms"
             << " delay_exceeds=" << delay_exceeds
             << " zkp_proof_fails=" << zkp_proof_fails
             << " [SAFETY-CRITICAL]" << endl;

    if (delay_exceeds && zkp_proof_fails)
    {
        cout << "[S2] ⚠️ SIGNATURE S2 TRIGGERED!"
             << " hop_delay=" << hop_delay * 1000.0
             << "ms > Δ_max=" << S2_DELTA_MAX * 1000.0 << "ms"
             << " AND π_delay(u)=⊥ (ZKP timing proof fails)"
             << " on safety-critical flow " << flow_id
             << " sender node " << sender_sim_index
             << " t=" << Simulator::Now().GetSeconds() << "s" << endl;

        // Bucket is S2's OWN designated variant (1 = Attack 2, Selective Delay
        // DP), NOT active_attack_variant — same misattribution fix as S1
        // (see s1_detection.h). main.tex: "one primary signature per variant."
        // g_disable_s1_s2 gates the DETECTION RECORD only, never the
        // g_s2_gt_delay_exceeded ground-truth latch above — see s1_detection.h.
        const int S2_HOME_VARIANT = 1;   // Attack 2, per main.tex Signature S2
        if (!g_disable_s1_s2 && sender_sim_index < (uint32_t)total_size)
            ev_alarm_attributed(sender_sim_index, DSRC_RULE_S2, 1);   // raw decision, before the first-detection latch below
        if (!g_disable_s1_s2 &&
            sender_sim_index < (uint32_t)total_size &&
            !is_detected_node[S2_HOME_VARIANT][sender_sim_index])
        {
            record_detection_event(S2_HOME_VARIANT, sender_sim_index, DSRC_RULE_S2);
            cout << "[S2] record_detection_event fired for node "
                 << sender_sim_index << " variant=" << S2_HOME_VARIANT
                 << " at t=" << Simulator::Now().GetSeconds() << "s" << endl;
        }
        return true;
    }

    if (DETECTION_DEBUG_LOG_S2)
        cout << "[S2] No violation: hop_delay=" << hop_delay * 1000.0
             << "ms within Δ_max=" << S2_DELTA_MAX * 1000.0 << "ms" << endl;
    return false;
}

#endif // S2_DETECTION_H
