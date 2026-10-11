#!/usr/bin/env python3
"""make_manhattan_speeds.py -- Manhattan speed traces for Hydra (low 10 km/h and high 140 km/h mobility arms), supervisor 2026-10-10.
Method: time scaling of one long base run (see METHOD below); the measured mean moving speed of each trace equals its label.
Inputs : sumo_sim/manhattan/manhattan.net.xml.  Outputs: ~/ns3_g13/mobility/mobility_manhattan_v<S>.tcl, docs/hydra/manhattan_speed_traces.csv"""
import csv, random, subprocess, sys, xml.etree.ElementTree as ET
from pathlib import Path
sys.path.insert(0, "/home/sdvn_hidden_attacks/.pyenv/versions/3.10.14/lib/python3.10/site-packages/sumo/tools")
import sumolib
REPO = Path(__file__).resolve().parent.parent; D = REPO / "sumo_sim" / "manhattan"; MOB = Path.home() / "ns3_g13/mobility"
N, SEED, DEP_END, SIM = 400, 20261009, 44.0, 181
TARGETS = [10, 140]
net = sumolib.net.readNet(str(D / "manhattan.net.xml"))
edges = [e for e in net.getEdges() if e.allows("passenger") and e.getLength() > 30]
def reach(e0):
    seen, st = {e0}, [e0]
    while st:
        for n in st.pop().getOutgoing():
            if n not in seen and n.allows("passenger"): seen.add(n); st.append(n)
    return seen
def pool_for(rng):
    best = max((reach(rng.choice(edges)) for _ in range(6)), key=len); return [e for e in edges if e in best]
def run_sumo(routes, times, factor, horizon, tag):
    rou, fcd = D / f"routes_{tag}.rou.xml", D / f"fcd_{tag}.xml"
    with open(rou, "w") as f:
        f.write(f'<routes>\n<vType id="car" vClass="passenger" accel="2.6" decel="4.5" length="4.5" maxSpeed="80" speedFactor="{factor:.4f}" speedDev="0" sigma="0.5"/>\n')
        for k in sorted(range(N), key=lambda k: times[k]):
            f.write(f'<vehicle id="v{k}" type="car" depart="{times[k]:.2f}" departLane="best" departSpeed="max"><route edges="{" ".join(routes[k])}"/></vehicle>\n')
        f.write("</routes>\n")
    subprocess.run(["sumo", "-n", str(D / "manhattan.net.xml"), "-r", str(rou), "--fcd-output", str(fcd), "--begin", "0", "--end", str(horizon),
                    "--step-length", "1", "--no-warnings", "--no-step-log", "--seed", "1", "--time-to-teleport", "-1"], check=True, cwd=D)
    pos = {k: [] for k in range(N)}; sp = []
    for _, el in ET.iterparse(fcd, events=("end",)):
        if el.tag == "timestep":
            t = float(el.get("time"))
            for v in el.findall("vehicle"):
                pos[int(v.get("id")[1:])].append((t, float(v.get("x")), float(v.get("y")))); sp.append(float(v.get("speed")))
            el.clear()
    mv = [x for x in sp if x > 0.5]
    return pos, (3.6 * sum(mv) / len(mv) if mv else 0.0)
# METHOD: time scaling, as for the Los Angeles speed traces (make_traces.py). SUMO cannot reach a 140 km/h MEAN on 80 m Manhattan blocks by raising
# speed limits (calibration saturated at 47 km/h: junction and acceleration limits), so one long base run at the normal limits is time-scaled per
# vehicle: same routes and departures, segment durations / k, speeds * k, k = target / measured mean moving speed of the base run.
rng = random.Random(SEED); pool = pool_for(rng)
times = [DEP_END * j / N for j in range(N)]; random.Random(SEED).shuffle(times)
HORIZON = int(SIM * 4.6) + 20
def new_route(min_len=HORIZON * 13.0):
    cur = rng.choice(pool); route = [cur]; length = cur.getLength(); tries = 0
    while length < min_len and tries < 300:
        tries += 1; dst = rng.choice(pool)
        if dst == cur: continue
        path, _ = net.getShortestPath(cur, dst)
        if not path or len(path) < 2: continue
        route += path[1:]; length += sum(e.getLength() for e in path[1:]); cur = path[-1]
    return [e.getID() for e in route]
routes = {k: new_route() for k in range(N)}
for attempt in range(12):
    pos, base_mv = run_sumo(routes, times, 1.0, HORIZON, "long")
    bad = [k for k in range(N) if not pos[k] or pos[k][-1][0] < HORIZON - 2]
    print(f"attempt {attempt}: {len(bad)} vehicles leave before {HORIZON} s; base mean moving {base_mv:.1f} km/h", flush=True)
    if not bad: break
    for k in bad: routes[k] = new_route()
else: raise SystemExit("could not keep every vehicle in the network")
rows = []
for tgt in TARGETS:
    k = tgt / base_mv
    lines, events, spd = [], [], []
    for n in range(N):
        p = pos[n]; d = p[0][0]
        lines += [f"$node_({n}) set X_ {p[0][1]:.2f}", f"$node_({n}) set Y_ {p[0][2]:.2f}", f"$node_({n}) set Z_ 0"]
        for (t0, x0, y0), (t1, x1, y1) in zip(p, p[1:]):
            ta, tb = d + (t0 - d) / k, d + (t1 - d) / k
            if ta > SIM + 1: break
            dist = ((x1 - x0) ** 2 + (y1 - y0) ** 2) ** 0.5; v = dist / max(tb - ta, 1e-6)
            events.append((ta, f'$ns_ at {ta:.4f} "$node_({n}) setdest {x1:.2f} {y1:.2f} {v:.4f}"')); spd.append(v)
    events.sort(key=lambda e: e[0])
    out = MOB / f"mobility_manhattan_v{tgt}.tcl"
    out.write_text("\n".join(lines) + "\n" + "\n".join(e for _, e in events) + "\n")
    mv = [x for x in spd if x > 0.5]; spd.sort()
    rows.append(dict(trace=out.name, target_kmh=tgt, time_scale_k=round(k, 3), mean_kmh=round(3.6 * sum(spd) / len(spd), 1),
                     mean_moving_kmh=round(3.6 * sum(mv) / len(mv), 1), p95_kmh=round(3.6 * spd[int(.95 * len(spd))], 1), max_kmh=round(3.6 * spd[-1], 1),
                     moving_share=round(len(mv) / len(spd), 3)))
    print(rows[-1], flush=True)
with open(REPO / "docs" / "hydra" / "manhattan_speed_traces.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); [w.writerow(r) for r in rows]
