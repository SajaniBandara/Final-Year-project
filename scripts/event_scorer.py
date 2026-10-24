#!/usr/bin/env python3
"""event_scorer.py -- event-based per-cycle scoring (supervisor 2026-10-08). Reads NO latched state.

Input : results_routing/events_<run>.csv written by scratch/event_log.h (rows cycle,node,kind,value).
Unit  : scored node = RSU (node id N_V..N_V+N_R-1) x routing cycle (1 s).
Rules (supervisor 2026-10-08, amended 2026-10-09: rule 4 DROPPED -- every node is scored in every cycle; A3/A4 use a STATE label):
  positive      node performed an attack action in the cycle that reached an honest node (kind ACT), even if
                blocked afterwards; actions aborted by quarantine enforcement are never logged.
  flagged       any detector alarm on the node. An alarm with window w raised at cycle c covers cycles
                c-w+1..c; every covered cycle in which the node attacked is a TP. If the node did not attack
                anywhere in the window, the alarm is an FP in cycle c.
  quarantine    (rule 4 dropped) every node is scored in every cycle; false quarantines are a separate count.
                `stop_after_quarantine=True` only reproduces the superseded rule for diagnostics.
  state label   A3/A4 (variants 2/3): a node is positive from its first attacker-injected TCAM entry until the last
                such entry has aged out or been removed (STATE rows); alarms inside that interval are true.
  per-cycle counts TP FP FN TN sum to the scored nodes every cycle.
Headline M1 = MCC of counts summed over cycles >= warm-up. CI from per-cycle MCC values (cycles where MCC is
undefined are skipped and counted).
"""
import argparse, csv, math, os, sys
from collections import defaultdict

FLAG_NAMES = ["S1","S2","S3","S4","S5","S6","S7","S8","LSTM","WIT_DA","WIT_NFA","BTMM_PKT","QUAR","R_ANOM","TAP","SFTO","FADE","LSTM_D","LSTM_T","S1_STATIC"]   # audit 2026-10-18: + same-family corroborated LSTM (delay, flow table)
WARMUP_S = 45.0   # one warm-up for all runs: after the last vehicle start (44 s in the N=200 trace)
BASELINE_BITS = (1 << 14) | (1 << 15) | (1 << 16) | (1 << 19)   # TAP, SFTO, eFADE alarm sources + the AB13 shadow static S1 (audit 2026-10-24; logged only, never part of MOBIGUARD's system score)
WITNESS_BITS = (1 << 9) | (1 << 10)
# Audit 2026-10-16 (opt-in, default off): AUDIT_HF_LABEL forces the hidden-forwarding truth convention ("per_action",
# "latched", "latched_to_end") instead of "auto"; AUDIT_WINDOW=w scores EVERY alarm source, baselines included, on the
# same window w, so MOBIGUARD and the baselines are judged under one convention.
AUDIT_HF_LABEL = os.environ.get("AUDIT_HF_LABEL", "")
AUDIT_WINDOW = int(os.environ.get("AUDIT_WINDOW", "0") or 0)   # witness alerts are logged as alarms from their own source; excluded unless asked


def mcc(tp, fp, fn, tn):
    """nan = undefined (a class is absent: no positives or no negatives, e.g. p=0 / p=100).
    0.0 when both classes exist but the detector flags nothing or everything (standard MCC convention)."""
    if (tp + fn) == 0 or (tn + fp) == 0:
        return float("nan")
    d = (tp+fp)*(tp+fn)*(tn+fp)*(tn+fn)
    return (tp*tn - fp*fn)/math.sqrt(d) if d > 0 else 0.0


def parse(path):
    ev = dict(act=defaultdict(int), alm=defaultdict(list), qua={}, fire=defaultdict(lambda: defaultdict(int)),
              wit=defaultdict(int), atk=set(), commit="", last_cycle=0, qua_events=defaultdict(list),
              state=defaultdict(int), dec=defaultdict(lambda: defaultdict(int)), variant=-1, uv={}, m4={}, quax={}, td={}, rev={}, ctrlc={}, cfg={}, ttda={}, ttdl=defaultdict(dict))
    for line in open(path):
        line = line.strip()
        if line.startswith("# commit="):
            ev["commit"] = line.split("=", 1)[1]; continue
        if line.startswith("# cfg "):
            ev["cfg"] = dict(kv.split("=", 1) for kv in line[6:].split() if "=" in kv); continue
        if line.startswith("# variant="):
            ev["variant"] = int(line.split("=", 1)[1]); continue
        if not line or line.startswith("#") or line.startswith("cycle,"):
            continue
        c, n, kind, val = line.split(",", 3)
        c, n = int(c), int(n)
        ev["last_cycle"] = max(ev["last_cycle"], c)
        if kind == "ACT":   ev["act"][(c, n)] += int(val)
        elif kind == "ALM1":  ev["alm"][n].append((c, 1, int(val)))
        elif kind == "ALM10": ev["alm"][n].append((c, 10, int(val)))
        elif kind == "QUA":
            ev["qua_events"][c].append(n)
            if n not in ev["qua"] or c < ev["qua"][n]: ev["qua"][n] = c
        elif kind == "FIRE":
            b, k = val.split(":"); ev["fire"][c][int(b)] += int(k)
        elif kind == "WIT":
            t, k = val.split(":"); ev["wit"][(c, int(t))] += int(k)
        elif kind == "ATK": ev["atk"].add(n)
        elif kind == "STATE": ev["state"][(c, n)] = int(val)
        elif kind == "UTIL":
            f = val.split(":"); ev["uv"][(c, n)] = (float(f[0]), float(f[1]), float(f[2])) + ((float(f[3]),) if len(f) > 3 else ())
        elif kind == "QUAX":
            f = val.split(":"); ev["quax"][n] = dict(cycle=c, type=int(f[0]), t=float(f[1]), trust=float(f[2]), dec=[int(x) for x in f[3:11]])
        elif kind == "TD":
            f = val.split(":"); ev["td"][n] = dict(type=int(f[0]), dec=[int(x) for x in f[1:9]])
        elif kind == "REV": ev["rev"][n] = float(val)
        elif kind == "CTRLC": ev["ctrlc"][n] = int(val)
        elif kind == "M4":
            a, b, d = val.split(":"); ev["m4"][n] = (float(a), float(b), float(d))
        elif kind == "DEC":
            b, k = val.split(":"); ev["dec"][c][int(b)] += int(k)
        elif kind == "TTDA": ev["ttda"][n] = float(val)                    # audit 2026-10-17: first attack action (s)
        elif kind == "TTDL":
            b, t = val.split(":"); ev["ttdl"][n][int(b)] = float(t)          # first alarm per source at/after it (s)
    return ev


# Supervisor audit 2026-10-17/18 (decisions 42 and the 2026-10-18 corroboration call): every detector runs in every run, and each paper scores M1 on
# ITS OWN signature family against its matched baseline. Delay (A1, A2): S1, S2 and the LSTM alarms that S1/S2 corroborate (LSTM_D). Flow table
# (A3, A4): S3, S4 and the LSTM alarms that S3/S4 corroborate (LSTM_T). Hidden forwarding (A5-A8): S5-S8, R_anom, the LSTM (any-rule
# corroboration); witness alarms for A7/A8 only. Benign runs: every MOBIGUARD detector. AUDIT_SCORING=system restores system-level scoring.
AUDIT_SCORING = os.environ.get("AUDIT_SCORING", "family")
def _b(*names): return sum(1 << FLAG_NAMES.index(x) for x in names)
def family_mask(variant):
    if variant in (0, 1): return _b("S1", "S2", "LSTM_D")
    if variant in (2, 3): return _b("S3", "S4", "LSTM_T")
    if variant in (4, 5): return _b("S5", "S6", "S7", "S8", "LSTM", "R_ANOM")
    if variant in (6, 7): return _b("S5", "S6", "S7", "S8", "LSTM", "R_ANOM", "WIT_DA", "WIT_NFA")
    return None

def score(ev, n_veh, n_rsu, total_cycles=None, warmup=WARMUP_S, stop_after_quarantine=False, alarm_mask=None, hf_label="auto"):
    T = total_cycles if total_cycles is not None else ev["last_cycle"] + 1
    if alarm_mask is None:
        # Witness quorum alarms (2f+1 distinct verified alerts) count in the S7/S8 score (supervisor 2026-10-10, audit b): A7/A8 only.
        # Elsewhere a witness-only alarm is not an alarm unless asked for.
        lrad_bits = ~(BASELINE_BITS) & 0xFFFFFFFF      # MOBIGUARD's own score never contains a baseline's alarms (SFTO rides in the A3/A4 LRAD run)
        c_ = ev.get("cfg", {})
        if str(c_.get("tap", "0")) == "1" and str(c_.get("lrad_obu", "0")) == "0": alarm_mask = 1 << 14   # an isolated TAP run (LRAD off) is scored on TAP alone; TAP riding in a full run is scored by mask
        elif AUDIT_SCORING == "family" and family_mask(ev.get("variant", -1)) is not None: alarm_mask = family_mask(ev.get("variant", -1))
        else: alarm_mask = lrad_bits if ev.get("variant", -1) in (6, 7) else (lrad_bits & ~WITNESS_BITS)
    if hf_label == "auto" and AUDIT_HF_LABEL:
        hf_label = AUDIT_HF_LABEL
    if hf_label == "auto":
        # Supervisor 2026-10-16 (A1): hidden-forwarding truth is the PER-ACTION label, the same as A1/A2. latched / latched_to_end are no longer the default.
        # On the same A6 runs this moves DR 0.53 -> 0.95 and FPR 0.04 % -> 16.6 %; that FPR is real (Build 1 removes its source). Pass hf_label="latched_to_end"
        # explicitly to reproduce the earlier convention.
        hf_label = "per_action"
    if hf_label == "auto":
        # VANGUARD-HF paper convention (audit a, 2026-10-10) -- no longer reachable by default: hidden-forwarding truth is latched from the node's first attack action. In a
        # detection-only run the quarantine is only a trust state and the node keeps attacking, so it stays latched to the end of the run;
        # in a closed-loop run quarantine ends the attack, so it is latched until quarantine. Seeds 2,3 A5-A8: pooled M1 0.51 vs 0.42 per-action.
        hf_label = "latched_to_end" if str(ev.get("cfg", {}).get("enforcement", "0")) == "0" else "latched"
    contained_cut = str(ev.get("cfg", {}).get("enforcement", "0")) == "1"
    nodes = range(n_veh, n_veh + n_rsu)
    rows = []
    per = [dict(c=c, scored=0, TP=0, FP=0, FN=0, TN=0) for c in range(T)]
    for n in nodes:
        q = ev["qua"].get(n, None) if stop_after_quarantine else None   # scored through cycle q inclusive
        if ev.get("variant", -1) in (2, 3):     # A3/A4: STATE label (S3/S4 test table state)
            sc = [c for (c, nn) in ev["state"] if nn == n]
            acts = set(range(min(sc), max(sc) + 1)) if sc else set()
        else:                                    # A1, A2, A5-A8 and benign: ACTION label
            acts = {c for (c, nn) in ev["act"] if nn == n}
            if hf_label in ("latched", "latched_to_end") and ev.get("variant", -1) in (4, 5, 6, 7) and acts:
                # VANGUARD-HF paper: "hidden forwarding ground truth latched from a node's first attack action until quarantine rather than for the
                # run's duration, since the persistent, ongoing nature of a compromised routing rule is what S5 through S8 actually test for"
                # "latched": ends at the node's quarantine (right in closed loop, where quarantine ends the attack). "latched_to_end": detection-only runs,
                # where the quarantine is only a trust STATE and the node keeps attacking, so the label stays on to the end of the run.
                q_end = ev["qua"].get(n, T - 1) if hf_label == "latched" else T - 1
                acts = set(range(min(acts), max(min(acts), q_end) + 1))
        covered, fp_cycles = set(), {}
        for (c, w, mask) in ev["alm"].get(n, []):
            if AUDIT_WINDOW: w = AUDIT_WINDOW
            if alarm_mask is not None and not (mask & alarm_mask):
                continue          # score only the chosen detector(s), e.g. SFTO alone
            if contained_cut and n in ev["qua"] and c > ev["qua"][n] and (mask & ~BASELINE_BITS & 0xFFFFFFFF) and not (mask & BASELINE_BITS):
                continue          # contained nodes are no longer accused: MOBIGUARD alarms after the node's quarantine cycle are not scored
                                  # (the simulator applies the same rule from 37e3589 on; this makes older closed-loop runs consistent)
            win = range(max(0, c - w + 1), c + 1)
            if any(x in acts for x in win):
                covered.update(win)
            else:
                fp_cycles[c] = fp_cycles.get(c, 0) | mask
        for c in range(T):
            if q is not None and c > q:
                continue                         # not scored from the cycle after quarantine
            p = per[c]; p["scored"] += 1
            if c in acts:
                p["TP" if c in covered else "FN"] += 1
            else:
                if c in fp_cycles:
                    p["FP"] += 1
                    for b, nm in enumerate(FLAG_NAMES):
                        if fp_cycles[c] >> b & 1: p["fpsrc_" + nm] = p.get("fpsrc_" + nm, 0) + 1
                else:
                    p["TN"] += 1
    for p in per:
        c = p["c"]
        p["MCC"] = mcc(p["TP"], p["FP"], p["FN"], p["TN"])
        p["quar_events"] = sum(1 for n in ev["qua_events"].get(c, []) if n_veh <= n < n_veh + n_rsu)
        for b, nm in enumerate(FLAG_NAMES):
            p["fire_" + nm] = ev["fire"].get(c, {}).get(b, 0)
        p["wit_DA"] = ev["wit"].get((c, 0), 0); p["wit_NFA"] = ev["wit"].get((c, 1), 0)
        p["ACT"] = sum(v for (cc, nn), v in ev["act"].items() if cc == c)
    post = [p for p in per if p["c"] >= warmup]
    tp, fp, fn, tn = (sum(p[k] for p in post) for k in ("TP", "FP", "FN", "TN"))
    vals = [p["MCC"] for p in post if not math.isnan(p["MCC"])]
    m = sum(vals)/len(vals) if vals else float("nan")
    sd = math.sqrt(sum((v-m)**2 for v in vals)/(len(vals)-1)) if len(vals) > 1 else float("nan")
    # false quarantines: benign RSUs (never attacked up to and including the quarantine cycle) and benign vehicles
    false_q = 0; true_q = 0
    for n, c in ev["qua"].items():
        if n_veh <= n < n_veh + n_rsu:
            attacked = any(cc <= c and nn == n for (cc, nn) in ev["act"])
        elif n < n_veh:
            attacked = n in ev["atk"]
        else:
            attacked = False
        if attacked: true_q += 1
        else: false_q += 1
    dec_tot = defaultdict(int)
    for cc, d in ev["dec"].items():
        if cc >= warmup:
            for b, k in d.items(): dec_tot[FLAG_NAMES[b] if b < len(FLAG_NAMES) else str(b)] += k
    summ = dict(commit=ev["commit"], variant=ev.get("variant", -1), decisions=dict(dec_tot), TPFN=tp + fn, cycles=T, warmup=warmup, TP=tp, FP=fp, FN=fn, TN=tn,
                M1=mcc(tp, fp, fn, tn), DR=(tp/(tp+fn) if tp+fn else float("nan")),
                FPR=(fp/(fp+tn) if fp+tn else float("nan")),
                mcc_cycle_mean=m, mcc_cycle_ci95=(1.96*sd/math.sqrt(len(vals)) if len(vals) > 1 else float("nan")),
                mcc_cycles_defined=len(vals), mcc_cycles_undefined=len(post)-len(vals),
                quarantined_true=true_q, quarantined_false=false_q,
                fire_totals={nm: sum(p["fire_"+nm] for p in post) for nm in FLAG_NAMES},
                fp_by_src={nm: sum(p.get("fpsrc_"+nm, 0) for p in post) for nm in FLAG_NAMES if sum(p.get("fpsrc_"+nm, 0) for p in post)})
    return per, summ


def check_same_positives(named_scores):
    """named_scores: {arm_name: summary}. Flags any two arms whose TP+FN differ: their M1 must not be compared."""
    ref_name, ref = next(iter(named_scores.items()))
    bad = [(n, s["TPFN"]) for n, s in named_scores.items() if s["TPFN"] != ref["TPFN"]]
    return (len(bad) == 0), dict(reference=(ref_name, ref["TPFN"]), differing=bad)


def time_to_detection_ms(ev, n_veh, n_rsu, alarm_mask=None):
    """Packet-level time to detection (audit 2026-10-17, decision 44): for every scored RSU with an attack action, milliseconds from its FIRST attack
    action to the first alarm (from a source in alarm_mask) raised on it at or after that action. Needs a build that logs TTDA/TTDL rows."""
    if alarm_mask is None and AUDIT_SCORING == "family" and family_mask(ev.get("variant", -1)) is not None:
        alarm_mask = family_mask(ev.get("variant", -1))
    if alarm_mask is None:
        lrad_bits = ~(BASELINE_BITS) & 0xFFFFFFFF
        alarm_mask = lrad_bits if ev.get("variant", -1) in (6, 7) else (lrad_bits & ~WITNESS_BITS)
    # Supervisor 2026-10-21: the clock starts at max(first action, end of the warm-up). Before the warm-up nothing is scored and some detectors
    # (S4) are silent by design, so an action that began earlier is timed from the warm-up end -- the same rule for every detector and baseline.
    ttd, n_att = [], 0
    for n, ta in ev.get("ttda", {}).items():
        if not (n_veh <= n < n_veh + n_rsu): continue
        n_att += 1; t0 = max(ta, WARMUP_S)
        ts = [t for b, t in ev["ttdl"].get(n, {}).items() if b & alarm_mask]
        if ts: ttd.append(max(0.0, 1000.0 * (min(ts) - t0)))
    ttd.sort()
    med = (ttd[len(ttd) // 2] if len(ttd) % 2 else 0.5 * (ttd[len(ttd) // 2 - 1] + ttd[len(ttd) // 2])) if ttd else float("nan")
    return dict(n_attackers=n_att, n_detected=len(ttd), median_ms=med, mean_ms=(sum(ttd) / len(ttd) if ttd else float("nan")), undetected=n_att - len(ttd))


def time_to_detection(ev, n_veh, n_rsu, alarm_mask=None, warmup=WARMUP_S):
    """Time to detection (supervisor 2026-10-16, A6): for every attacker RSU node (a node with at least one attack action), cycles from its FIRST attack action to the
    first TRUE alarm, i.e. an alarm (window w raised at cycle c covers c-w+1..c) whose window contains a cycle in which the node acted. Alarms before the first action
    are false and do not count. Returns dict(n_attackers, n_detected, median, mean, undetected). Cycles are routing cycles (1 s)."""
    if alarm_mask is None and AUDIT_SCORING == "family" and family_mask(ev.get("variant", -1)) is not None:
        alarm_mask = family_mask(ev.get("variant", -1))
    if alarm_mask is None:
        lrad_bits = ~(BASELINE_BITS) & 0xFFFFFFFF
        alarm_mask = lrad_bits if ev.get("variant", -1) in (6, 7) else (lrad_bits & ~WITNESS_BITS)
    ttd = []; n_att = 0
    for n in range(n_veh, n_veh + n_rsu):
        acts = sorted(c for (c, nn) in ev["act"] if nn == n)
        if not acts and ev.get("variant", -1) in (2, 3):
            acts = sorted(c for (c, nn), v in ev["state"].items() if nn == n and v > 0)
        if not acts: continue
        n_att += 1; first = acts[0]; aset = set(acts); best = None
        for (c, w, mask) in ev["alm"].get(n, []):
            if alarm_mask is not None and not (mask & alarm_mask): continue
            win = range(max(0, c - w + 1), c + 1)
            if any(x in aset for x in win):
                t = max(c, first) - first
                if best is None or t < best: best = t
        if best is not None: ttd.append(best)
    ttd.sort()
    med = (ttd[len(ttd) // 2] if len(ttd) % 2 else 0.5 * (ttd[len(ttd) // 2 - 1] + ttd[len(ttd) // 2])) if ttd else float("nan")
    return dict(n_attackers=n_att, n_detected=len(ttd), median=med, mean=(sum(ttd) / len(ttd) if ttd else float("nan")), undetected=n_att - len(ttd))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("events"); ap.add_argument("--n-veh", type=int, default=200); ap.add_argument("--n-rsu", type=int, default=64)
    ap.add_argument("--cycles", type=int, default=None); ap.add_argument("--warmup", type=float, default=WARMUP_S)
    ap.add_argument("--out", default=None, help="write per-cycle CSV here")
    ap.add_argument("--quarantine-stop", action="store_true",
                    help="superseded rule 4 (stop scoring a node after its quarantine); diagnostic only")
    ap.add_argument("--include-witness", action="store_true", help="count witness alerts as alarms")
    a = ap.parse_args()
    per, s = score(parse(a.events), a.n_veh, a.n_rsu, a.cycles, a.warmup, a.quarantine_stop, 0xFFFFFFFF if a.include_witness else None)
    if a.out:
        with open(a.out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(per[0].keys())); w.writeheader(); w.writerows(per)
    for k, v in s.items(): print(f"{k}: {v}")


if __name__ == "__main__":
    main()
