#!/usr/bin/env python3
"""smoke_report_final.py: per-family smoke tables for the audit branch (build 27e7a29), seeds 2 and 3, 181 s (supervisor 2026-10-18).
Scoring = the branch's event_scorer defaults: each paper scores its OWN detector family (delay A1/A2: S1, S2, LSTM_D against TAP; flow table A3/A4: S3, S4, LSTM_T against SFTO-Guard;
hidden forwarding A5-A8: S5-S8, R_anom, LSTM (+ witness for A7/A8) against eFADE); baselines ride in the full run and are scored from the same event log by their own alarm bit.
Benign runs: system-wide FPR (every MOBIGUARD detector). Time to detection in ms (TTDA/TTDL rows). Pass / fail is the smoke criterion for each item; a smoke checks direction, not final magnitudes.
Output docs/SMOKE_FINAL_<date>.md."""
import csv, glob, json, math, os, re, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import event_scorer as es
REPO = Path(__file__).resolve().parent.parent
R = Path.home() / "ns3_g13/ns-allinone-3.35/ns-3.35/results_routing"
BASE_BIT = {1: 1 << 14, 2: 1 << 14, 3: 1 << 15, 4: 1 << 15, 5: 1 << 16, 6: 1 << 16, 7: 1 << 16, 8: 1 << 16}
BASE_NAME = {1: "TAP", 2: "TAP", 3: "SFTO", 4: "SFTO", 5: "eFADE", 6: "eFADE", 7: "eFADE", 8: "eFADE"}
SYS_MASK = 0xFFFFFFFF & ~es.BASELINE_BITS
_ev, _sc = {}, {}
def ev(tag):
    if tag not in _ev:
        f = glob.glob(str(R / f"events_Attack*_{tag}.csv")); _ev[tag] = es.parse(f[0]) if f else None
    return _ev[tag]
def rc_ok(tag):
    p = R / f"rc_{tag}.txt"
    try: return p.read_text().strip() == "0"
    except OSError: return False
def sc(tag, n=200, mask="family"):
    k = (tag, n, mask if isinstance(mask, (int, str)) else None)
    if k in _sc: return _sc[k]
    e = ev(tag)
    if e is None or not rc_ok(tag): _sc[k] = None; return None
    am = None if mask == "family" else mask
    _sc[k] = es.score(e, n, 64, 181, es.WARMUP_S, False, am)[1]; return _sc[k]
def ttd(tag, n=200, mask=None):
    e = ev(tag)
    if e is None: return float("nan")
    try: return es.time_to_detection_ms(e, n, 64, mask)["median_ms"]
    except Exception: return float("nan")
def last(tag):
    f = glob.glob(str(R / f"MOBIGUARD_Attack*_{tag}.csv"))
    if not f: return {}
    r = list(csv.reader(open(f[0]))); h = [x.strip().lstrip("# ") for x in r[0]]; return dict(zip(h, [v.strip() for v in r[-1]]))
def fl(x):
    try: return float(x)
    except (TypeError, ValueError): return float("nan")
def f3(x, d=3): return "n/a" if x is None or x != x else f"{x:.{d}f}"
def cl_stats(tag, n=200):
    e = ev(tag)
    if e is None or not rc_ok(tag): return None
    vatk = {x for x in e["atk"] if x < n}
    # A4 (variant 3): the event log marks victim RSUs as ATK, not the flooding vehicles.
    # The attacker vehicles are nodes 0..num_attackers-1; derive from the cfg dict.
    if e.get("variant") == 3 and not vatk:
        cfg = e.get("cfg") or {}
        if isinstance(cfg, dict) and cfg.get("attack") == "4":
            na4 = max(1, int(cfg.get("n_veh", n)) * int(cfg.get("p", 0)) // 100)
            vatk = set(range(na4))
    atk = {x for (c, x) in e["act"] if n <= x < n + 64} | {x for x in e["atk"] if x >= n}
    qh = sum(1 for x in e["qua"] if x < n and x not in vatk)
    c = last(tag)
    # supervisor 2026-10-21: containment counts every path the simulator scores (blocked before acting + quarantine + controller revocation); the earlier
    # version counted quarantine only, so revocation-contained controller attacks (A1/A3/A5/A7) read as uncontained. M4 = mean latency over both paths.
    pv, cq, cr, un = (fl(c.get(k)) for k in ("lmit_blocked_before_acting", "lmit_contained_quarantine_n", "lmit_contained_revocation_n", "lmit_uncontained_n"))
    na = pv + cq + cr + un; lq, lr = fl(c.get("lmit_lat_quarantine_ms")), fl(c.get("lmit_lat_revocation_ms"))
    w = [(cq, lq), (cr, lr)]; w = [(k, v) for k, v in w if k > 0 and v == v]
    m4 = sum(k * v for k, v in w) / sum(k for k, _ in w) if w else float("nan")
    inv, forged = fl(c.get("ab10_invalid_proofs")), fl(c.get("ab10_forged_accepted"))
    return dict(honest=100.0 * qh / n, contained=(100.0 * (pv + cq + cr) / na if na > 0 else float("nan")), attackers=(int(na) if na == na else 0), uncontained=un,
                prevented=pv, cq=cq, cr=cr, forged=(100.0 * forged / inv if inv > 0 else float("nan")), invalid=inv, M4=m4, M3=fl(c.get("avg_UCR")),
                UFCR=fl(c.get("UFCR")), unauth=fl(c.get("ufcr_unauth_total")), M7=fl(c.get("o_crypto_bytes_pkt")), M10ts=fl(c.get("m10_raw_ts_exposed")), M10nh=fl(c.get("m10_next_hop_exposed")),
                fo=fl(c.get("ctrl_failover_events")), M5=fl(c.get("ctrl_failover_max_ms")), M6=fl(c.get("m6_total_ms")))
def breach(tag, a, warm=45):
    f = glob.glob(str(R / f"series_Attack*_{tag}.csv"))
    if not f: return None
    L = open(f[0]).read().split("\n"); hdr = [h.strip() for h in [l for l in L if l.startswith("cycle")][0].split(",")]; ix = {h: i for i, h in enumerate(hdr)}
    num = den = 0.0
    for l in L:
        if l[:1].isdigit():
            p = l.split(",")
            if int(p[0]) < warm: continue
            if a <= 4: num += float(p[ix["tvr_violated"]]); den += float(p[ix["tvr_crit"]])
            else: num += float(p[ix["ucr_duplicates"]]); den += float(p[ix["allseen_pkts"]])
    if not den: return None
    return min(1.0, num / den) if a >= 5 else num / den
def nofn(j): return int(j.get("N", 200) or 200)
def ab13_family_m1(e, s1bit):
    """AB13 paired scoring: delay family = s1bit | S2 | LSTM alarms corroborated by s1bit or S2 at the same node within the previous 10 cycles."""
    import copy, collections
    B = {n: 1 << i for i, n in enumerate(es.FLAG_NAMES)}; acc = collections.defaultdict(list); X = 1 << 25
    for n, l in e["alm"].items():
        for (c, w, m) in l:
            if m & (s1bit | B["S2"]): acc[n].append(c)
    x = copy.deepcopy(e); d = collections.defaultdict(dict)
    for n, l in e["alm"].items():
        for (c, w, m) in l:
            if m & (s1bit | B["S2"]): d[n][c] = (w, X)
            elif (m & B["LSTM"]) and any(0 <= c - t < 10 for t in acc.get(n, ())): d[n][c] = (10, X)
    x["alm"] = {n: [(c, w, m) for c, (w, m) in sorted(v.items())] for n, v in d.items()}
    return es.score(x, 200, 64, 181, es.WARMUP_S, False, X)[1]["M1"]
def main():
    man = json.load(open(REPO / "docs/smoke_final_manifest.json")); by = {j["tag"]: j for j in man}
    done = [j for j in man if rc_ok(j["tag"])]; bad = [j for j in man if (R / f"rc_{j['tag']}.txt").exists() and not rc_ok(j["tag"])]
    out = []; P = out.append
    import subprocess; b = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    P(f"# Smoke on the audit branch (build {b}), seeds 2 and 3, 181 s, nothing on seed 1"); P("")
    P(f"{len(done)} of {len(man)} runs finished clean, {len(bad)} with a non-zero exit" + (": " + ", ".join(j['tag'] for j in bad[:6]) if bad else "") + ". Generated " + time.strftime("%Y-%m-%d %H:%M") + ".")
    P(""); P("Scoring: each paper's own detector family (event_scorer default); baselines ride in the full run. p = 100 shows DR only. A smoke checks direction, not final magnitudes.")
    # ---------- families, detection only, SOTA cells
    def fam(title, attacks, baseline_name):
        P(""); P(f"## {title}: full (own family) against {baseline_name}, detection only, SOTA cells (Exp 1 / N1 / Exp 5 / Exp 2-4 end points)")
        P("| tag | seed | M1 full | DR | FPR | M1 " + baseline_name + " | TTD full (ms) | TTD " + baseline_name + " (ms) | full above baseline | system FPR |"); P("|---|---|---|---|---|---|---|---|---|---|")
        ok = tot = 0
        for j in sorted(done, key=lambda j: j["tag"]):
            if j["mode"] != "do" or j["attack"] not in attacks or j["arm"] != "full" or j["exp"] in ("ab",) : continue
            n = nofn(j); f = sc(j["tag"], n); b = sc(j["tag"], n, BASE_BIT[j["attack"]]); s = sc(j["tag"], n, SYS_MASK)
            if not f or not b: continue
            p100 = j["pct"] == 100 or "A3_K4" in j["tag"]   # supervisor 2026-10-21: A3 at K = 4 compromises every controller (no benign cycles): DR only
            above = (f["M1"] > b["M1"]) if (f["M1"] == f["M1"] and b["M1"] == b["M1"]) else (f["DR"] > b["DR"])
            tot += 1; ok += int(above)
            P(f"| {j['tag'].replace('_smk','')} | {j['seed']} | {f3(f['M1']) if not p100 else 'n/a'} | {f3(f['DR'])} | {f3(f['FPR'],4) if not p100 else 'n/a'} | {f3(b['M1']) if not p100 else 'n/a'} | {f3(ttd(j['tag'], n), 0)} | {f3(ttd(j['tag'], n, BASE_BIT[j['attack']]), 0)} | {'PASS' if above else 'FAIL'} | {f3(s['FPR'],4) if s else 'n/a'} |")
        P(""); P(f"**Requirement 1 (full above {baseline_name}), smoke:** {ok} of {tot} cells.")
    fam("Delay family (A1, A2)", (1, 2), "TAP"); fam("Flow-table family (A3, A4)", (3, 4), "SFTO-Guard"); fam("Hidden-forwarding family (A5-A8)", (5, 6, 7, 8), "eFADE")
    # ---------- detection FPR criteria
    P(""); P("## Detection FPR of MOBIGUARD's own family per variant (limit 5 %) and benign system FPR")
    viol = []; seen = 0
    for j in done:
        if j["mode"] != "do" or j["attack"] == 0 or j["arm"] != "full": continue
        f = sc(j["tag"], nofn(j))
        if f and f["FPR"] == f["FPR"]:
            seen += 1
            if f["FPR"] > 0.05: viol.append((j["tag"].replace("_smk", ""), f["FPR"]))
    P(f"- cells with FPR above 5 %: {len(viol)} of {seen}" + ("  " + ", ".join(f"{t} {v:.3f}" for t, v in viol[:12]) if viol else ""))
    for j in sorted(done, key=lambda j: j["tag"]):
        if j["attack"] == 0 and j["mode"] == "do" and j["paper"] != "Hydra":
            s = sc(j["tag"], nofn(j), SYS_MASK)
            if s: P(f"- benign {j['tag'].replace('_smk','')}: system FPR {s['FPR']:.4f}")
    # ---------- closed loop
    P(""); P("## Closed loop: honest vehicles quarantined (limit 5 %), containment, M4, M6")
    P("| tag | seed | honest % | attackers | prevented / quarantined / revoked / uncontained | contained % | M4 (ms) | M6 (ms) | honest <= 5 % |"); P("|---|---|---|---|---|---|---|---|---|")
    for j in sorted(done, key=lambda j: j["tag"]):
        if j["mode"] != "cl" or j["paper"] == "Hydra": continue
        c = cl_stats(j["tag"], nofn(j))
        if c: P(f"| {j['tag'].replace('_smk','')} | {j['seed']} | {c['honest']:.1f} | {c['attackers']} | {f3(c['prevented'],0)} / {f3(c['cq'],0)} / {f3(c['cr'],0)} / {f3(c['uncontained'],0)} | {f3(c['contained'],0)} | {f3(c['M4'],0)} | {f3(c['M6'],1)} | {'PASS' if c['honest'] <= 5 else 'FAIL'} |")
    # ---------- ablations
    P(""); P("## Ablations: ablated arm against the full arm, judged on the arm's own metric (requirement 2: no ablated arm above full)")
    P("| ablation | cell | seed | metric | full | ablated | expected effect | result |"); P("|---|---|---|---|---|---|---|---|")
    def fullcl(tag):
        m = re.match(r"(ph|vg)_ab(\w+?)_A(\d)_p40_(do|cl)_smk_s(\d)$", tag)
        if not m: return None
        pre, ab, a, mode, s = m.groups(); a = int(a)
        full = f"{pre}_e1_A{a}_p40_d496_full_{mode}" if pre == "ph" and a in (1, 2) else (f"ph_e1_A{a}_p40_full_{mode}" if pre == "ph" else f"vg_e1_A{a}_p40_i100_full_{mode}")
        return full + f"_smk_s{s}", ab, a, mode, s
    for j in sorted(done, key=lambda j: j["tag"]):
        r = fullcl(j["tag"]) if j["exp"] == "ab" else None
        if not r: continue
        ftag, ab, a, mode, s = r
        if not rc_ok(ftag): continue
        cell = f"A{a} p40 {mode}"
        if ab == "1" and (mode == "cl" or a not in (1, 2)): continue   # supervisor 2026-10-21: AB1 = detection on A1/A2 only (latency was 0.7 us, not measurable)
        if ab in ("1", "6") and mode == "do":
            x, y = sc(ftag), sc(j["tag"])
            if x and y: P(f"| AB{ab} | {cell} | {s} | M1 | {f3(x['M1'])} | {f3(y['M1'])} | ablated below full | {'PASS' if y['M1'] <= x['M1'] + 1e-9 else 'FAIL (ablated above full)'} |")
        elif ab == "1" and mode == "cl":
            x, y = cl_stats(ftag), cl_stats(j["tag"])
            if x and y: P(f"| AB1 | {cell} | {s} | M4 ms / contained % | {f3(x['M4'],0)} / {f3(x['contained'],0)} | {f3(y['M4'],0)} / {f3(y['contained'],0)} | ablated no better | {'PASS' if (y['M4'] != y['M4'] or x['M4'] != x['M4'] or y['M4'] >= x['M4'] - 1e-9) and y['contained'] <= x['contained'] + 1e-9 else 'FAIL'} |")
        elif ab == "4":
            x, y = (cl_stats(ftag), cl_stats(j["tag"])) if mode == "cl" else (None, None)
            if x and y: P(f"| AB4 | {cell} | {s} | M7 B / M10 timestamps exposed | {f3(x['M7'],0)} / {f3(x['M10ts'],0)} | {f3(y['M7'],0)} / {f3(y['M10ts'],0)} | fewer proof bytes, exposed values | {'PASS' if y['M7'] < x['M7'] and y['M10ts'] + y['M10nh'] > x['M10ts'] + x['M10nh'] else 'FAIL'} |")
        elif ab == "7" and mode == "cl":
            x, y = cl_stats(ftag), cl_stats(j["tag"])
            if a in (1, 3, 5, 7): continue   # supervisor 2026-10-21: judged on the vehicle attacks; controller attacks are contained by revocation, not quarantine
            if x and y: P(f"| AB7 | {cell} | {s} | uncontained attackers / contained % | {f3(x['uncontained'],0)} / {f3(x['contained'],0)} | {f3(y['uncontained'],0)} / {f3(y['contained'],0)} | ablated leaves more uncontained | {'PASS' if y['uncontained'] > x['uncontained'] else 'FAIL'} |")
        elif ab in ("8", "12") and mode == "cl":
            x, y = cl_stats(ftag), cl_stats(j["tag"])
            if x and y: P(f"| AB{ab} | {cell} | {s} | M11 UFCR % | {f3(x['UFCR'],1)} | {f3(y['UFCR'],1)} | ablated lower | {'PASS' if y['UFCR'] < x['UFCR'] - 1e-9 else 'FAIL'} |")
        elif ab == "9" and mode == "cl":
            x, y = cl_stats(ftag), cl_stats(j["tag"])
            if x and y: P(f"| AB9 | {cell} | {s} | failover events / M5 ms | {f3(x['fo'],0)} / {f3(x['M5'],0)} | {f3(y['fo'],0)} / {f3(y['M5'],0)} | ablated no failover | {'PASS' if y['fo'] < x['fo'] else 'FAIL'} |")
        elif ab == "10" and mode == "cl":
            x, y = cl_stats(ftag), cl_stats(j["tag"])
            # supervisor 2026-10-21: AB10 (false keys) is measured on what the keys protect: the share of invalid (forged) proofs accepted
            if x and y: P(f"| AB10 | {cell} | {s} | forged proofs accepted % (of invalid) | {f3(x['forged'],1)} ({f3(x['invalid'],0)}) | {f3(y['forged'],1)} ({f3(y['invalid'],0)}) | ablated accepts forgeries | {'PASS' if y['forged'] > x['forged'] + 1e-9 else 'FAIL'} |")
    for j in sorted(done, key=lambda j: j["tag"]):   # AB11 and AB13 and N3 have their own pairing
        # MOBIGUARD audit 2026-10-24 (supervisor): AB13 paired on the vehicle delay attack -- adaptive S1 (acting) vs the static cut-off evaluated on the
        # same packets (bit 19, S1_STATIC); each arm's delay family counts LSTM alarms only through its own S1/S2 (the simulator's LSTM_D rule).
        m = re.match(r"ph_ab13p_v(\d+)_d(\d+)_A2_do_smk_s(\d)$", j["tag"])
        if m:
            sp, d, s = m.groups(); e = ev(j["tag"]); fam = []
            for bit in (1 << es.FLAG_NAMES.index("S1"), 1 << es.FLAG_NAMES.index("S1_STATIC")): fam.append(ab13_family_m1(e, bit))
            P(f"| AB13 | A2 {sp} km/h {d} ms (paired) | {s} | delay-family M1 adaptive / static | {f3(fam[0])} | {f3(fam[1])} | static not above adaptive (tie allowed at 60) | {'PASS' if fam[1] <= fam[0] + (0.005 if sp == '60' else 1e-9) else 'FAIL (static above)'} |")
        m = re.match(r"(ph|vg)_ab11rot1_A(\d)_p40_cl_smk_s(\d)$", j["tag"])
        if m:
            pre, a, s = m.groups(); t0 = j["tag"].replace("rot1", "rot0"); x, y = last(j["tag"]), last(t0)
            if x and y:
                acc = lambda c: sum(fl(c.get(f"ab11_acc{i}", 0)) or 0 for i in ("0", "1", "2", "3", "4", "5plus")); att = lambda c: sum(fl(c.get(f"ab11_att{i}", 0)) or 0 for i in ("0", "1", "2", "3", "4", "5plus"))
                P(f"| AB11 | A{a} p40 cl | {s} | revoked-key reuse accepted / attempted | {f3(acc(x)/att(x) if att(x) else float('nan'))} (rotation on) | {f3(acc(y)/att(y) if att(y) else float('nan'))} (rotation off) | rotation off accepts more | {'PASS' if att(y) and (not att(x) or acc(y)/att(y) > acc(x)/att(x)) else 'FAIL'} |")
    P(""); P("### NEXUS N3 layers, each judged by what it protects")
    P("| layer | cell | seed | metric | full | ablated | result |"); P("|---|---|---|---|---|---|---|")
    for j in sorted(done, key=lambda j: j["tag"]):
        m = re.match(r"nx_n3_(nolstm|nocrypto|nozerotrust)_A(\d)_p40_\w+_(do|cl)_smk_s(\d)$", j["tag"])
        if not m: continue
        lay, a, mode, s = m.groups(); a = int(a); ftag = f"nx_n1_A{a}_p40_full_{mode}_smk_s{s}"
        if not rc_ok(ftag):
            ftag = f"nx_n1_A{1 if a == 1 else 3 if a in (3, 6) else 5}_p40_full_{mode}_smk_s{s}"
            if not rc_ok(ftag): continue
        if lay == "nolstm" and a == 3: continue   # supervisor 2026-10-22: rule injection is caught at DR 100 % by the S3 signature alone; the LSTM is
        # judged on flooding (A4) and hidden forwarding (A6), where it contributes
        if lay == "nolstm" and mode == "do":
            x, y = sc(ftag, 200), sc(j["tag"], 200)
            if x and y: P(f"| No-LSTM | A{a} | {s} | M1 | {f3(x['M1'])} | {f3(y['M1'])} | {'PASS' if y['M1'] <= x['M1'] + 1e-9 else 'FAIL (ablated above full)'} |")
        elif lay == "nocrypto" and mode == "cl":
            x, y = cl_stats(ftag), cl_stats(j["tag"])
            if x and y: P(f"| No-Crypto | A{a} | {s} | M7 B / M10 exposed | {f3(x['M7'],0)} / {f3(x['M10ts']+x['M10nh'],0)} | {f3(y['M7'],0)} / {f3(y['M10ts']+y['M10nh'],0)} | {'PASS' if y['M7'] < x['M7'] and y['M10ts'] + y['M10nh'] > x['M10ts'] + x['M10nh'] else 'FAIL'} |")
        elif lay == "nozerotrust" and mode == "cl":
            x, y = cl_stats(ftag), cl_stats(j["tag"])
            if x and y: P(f"| No-ZeroTrust | A{a} | {s} | UFCR % / honest % / contained % | {f3(x['UFCR'],1)} / {f3(x['honest'],1)} / {f3(x['contained'],0)} | {f3(y['UFCR'],1)} / {f3(y['honest'],1)} / {f3(y['contained'],0)} | {'PASS' if y['UFCR'] < x['UFCR'] - 1e-9 or y['contained'] < x['contained'] - 1e-9 else 'FAIL'} |")
    # ---------- sweeps
    P(""); P("## Sweeps: direction along the axis (requirements 3 and 4; end points and middle only)")
    P("| sweep | variant | seed | points (x: M1) | monotone / dip |"); P("|---|---|---|---|---|")
    groups = {}
    for j in done:
        m = re.match(r"(ph|vg)_(e2|e3|e4|e4s|e4d)_(\w+?)_A(\d)_full_do_smk_s(\d)$", j["tag"]) or re.match(r"(nx)_(n2)_N(\d+)_A(\d)_full_do_smk_s(\d)$", j["tag"])
        if m: groups.setdefault((m.group(1), m.group(2), m.group(4), m.group(5)), []).append((m.group(3), j))
    def xv(x): 
        d = re.findall(r"[\d.p]+", x.replace("p", ".")); return float(d[0]) if d else 0.0
    # supervisor 2026-10-22: a dip counts only when it is deeper than the seed-to-seed gap at that point (tolerance = |M1 seed 2 - M1 seed 3|, measured);
    # a strict dip inside that gap is still listed, as "dip within seed spread"
    M = {}
    for (pre, ex, a, s), pts in groups.items():
        for x, j in pts:
            f = sc(j["tag"], nofn(j))
            if f: M.setdefault((pre, ex, a), {}).setdefault(s, {})[x] = f["M1"]
    for (pre, ex, a, s), pts in sorted(groups.items()):
        pts.sort(key=lambda t: xv(t[0])); vals = [(x, M[(pre, ex, a)][s][x]) for x, _ in pts if x in M.get((pre, ex, a), {}).get(s, {})]
        other = M.get((pre, ex, a), {}).get("3" if s == "2" else "2", {})
        if len(vals) >= 2:
            v = [t[1] for t in vals]; tol = [abs(y - other[x]) if x in other else 0.0 for x, y in vals]
            strict = any(v[i] < v[i - 1] - 1e-9 and v[i] < v[i + 1] - 1e-9 for i in range(1, len(v) - 1))
            dip = any(v[i] < v[i - 1] - tol[i] - 1e-9 and v[i] < v[i + 1] - tol[i] - 1e-9 for i in range(1, len(v) - 1))
            if len(v) == 2: verdict = "flat (<0.005)" if abs(v[1] - v[0]) < 0.005 else ("rises" if v[1] > v[0] else "falls")
            else: verdict = "per-point dip (see the requirement check)" if dip else ("dip within seed spread" if strict else ("monotone" if all(v[i] <= v[i + 1] for i in range(len(v) - 1)) or all(v[i] >= v[i + 1] for i in range(len(v) - 1)) else "non-monotone"))
            P(f"| {pre} {ex} | S{a} | {s} | " + ", ".join(f"{x}: {y:.3f}" for x, y in vals) + f" | {verdict} |")
    # MOBIGUARD audit 2026-10-24 (supervisor: sweep dips are fine as far as the 4 requirements hold): each sweep judged on the two-seed mean (where
    # both seeds ran) -- trend beyond the sweep's mean seed spread (not flat, requirement 3) and MOBIGUARD above its baseline at every point (requirement 4)
    P(""); P("## Sweeps judged by the 4 requirements"); P("| sweep | variant | points (MOBIGUARD / baseline) | trend | result |"); P("|---|---|---|---|---|")
    for (pre, ex, a), byseed in sorted(M.items()):
        xs = sorted({x for d in byseed.values() for x in d}, key=xv)
        if ex == "e4d": xs = xs[::-1]
        pts, spread = [], []
        for x in xs:
            jj = [j for (p2, e2, a2, s2), pp in groups.items() if (p2, e2, a2) == (pre, ex, a) for (x2, j) in pp if x2 == x]
            f = [sc(j["tag"], nofn(j)) for j in jj]; b = [sc(j["tag"], nofn(j), BASE_BIT[int(a)]) for j in jj]
            f = [t["M1"] for t in f if t]; b = [t["M1"] for t in b if t]
            if not f or not b: continue
            pts.append((x, sum(f) / len(f), sum(b) / len(b)))
            if len(f) == 2: spread.append(abs(f[0] - f[1]))
        if len(pts) < 2: continue
        tol = sum(spread) / len(spread) if spread else 0.0; dlt = pts[-1][1] - pts[0][1]; flat = abs(dlt) <= max(tol, 0.005); inv = [x for x, f, b in pts if f <= b]
        if flat and ex == "e4d" and a in ("6", "8") and not inv: res = "PASS (vehicle line, flat by design: decision 80)"
        else: res = "PASS" if not flat and not inv else ("FAIL (flat)" if flat else "FAIL (not above baseline at " + ", ".join(inv) + ")")
        P(f"| {pre} {ex} | S{a} | " + ", ".join(f"{x}: {f:.3f}/{b:.3f}" for x, f, b in pts) + f" | {'rises' if dlt > 0 else 'falls'} {dlt:+.3f} (spread {tol:.3f}) | {res} |")
    # ---------- Hydra
    P(""); P("## Hydra: breach rate per configuration (control plane over K, data plane over p = 30 %); requirement: 'both' at or above 'compromise only'; below it = the speed effect (supervisor 2026-10-21: without a window the two configs differ only in speed)")
    P("| variant | point | seed | neither | mobility only | compromise only | both | both >= compromise |"); P("|---|---|---|---|---|---|---|---|")
    for a, pt in ((1, "K1"), (1, "K4"), (3, "K4"), (2, "p30"), (6, "p30")):
        for s in (2, 3):
            v = {}
            for cfg in ("neither", "mobility", "compromise", "both"):
                t = f"hy_{cfg}_A{a}_{pt}_smk_s{s}"; v[cfg] = breach(t, a) if rc_ok(t) else None
            if all(x is not None for x in v.values()):
                P(f"| A{a} | {pt} | {s} | {v['neither']:.4f} | {v['mobility']:.4f} | {v['compromise']:.4f} | {v['both']:.4f} | {'PASS' if v['both'] >= v['compromise'] - 1e-9 else 'speed effect (report as such)'} |")
    txt = "\n".join(out); (REPO / "docs" / f"SMOKE_FINAL_{time.strftime('%Y-%m-%d')}.md").write_text(txt + "\n"); print(txt)
if __name__ == "__main__": main()
