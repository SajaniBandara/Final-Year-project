#!/usr/bin/env python3
"""make_manhattan.py -- Manhattan (New York City) mobility trace for Hydra and NEXUS (supervisor 2026-10-08/10).
Input  sumo_sim/manhattan/manhattan.net.xml : real OSM extract (Midtown, Overpass 2026-10-11, bbox 40.7459,-73.9959 .. 40.7639,-73.9722, clipped), 2.0 x 2.0 km.
Output ~/ns3_g13/mobility/mobility_manhattan_N400_perm.tcl : 400 vehicles in a fixed random order (seed 20261009), departures uniform over 0-44 s,
first N ids = nested subsets for N = 100..400 (same construction as the LA mobility_urban_N400_perm.tcl), vehicles keep moving to 181 s (multi-leg routes).
No netgenerate / synthetic grid is used."""
import os, random, subprocess, sys, xml.etree.ElementTree as ET
from pathlib import Path
sys.path.insert(0, "/home/sdvn_hidden_attacks/.pyenv/versions/3.10.14/lib/python3.10/site-packages/sumo/tools")
import sumolib
REPO = Path(__file__).resolve().parent.parent; D = REPO / "sumo_sim" / "manhattan"
OUT = Path.home() / "ns3_g13/mobility/mobility_manhattan_N400_perm.tcl"
N, SEED, DEP_END, SIM = 400, 20261009, 44.0, 181
rng = random.Random(SEED)
net = sumolib.net.readNet(str(D / "manhattan.net.xml"))
edges = [e for e in net.getEdges() if e.allows("passenger") and e.getLength() > 30]
# largest strongly connected component by repeated reachability from a seed edge
def reach(e0):
    seen, st = {e0}, [e0]
    while st:
        for n in st.pop().getOutgoing():
            if n not in seen and n.allows("passenger"): seen.add(n); st.append(n)
    return seen
best = max((reach(rng.choice(edges)) for _ in range(6)), key=len)
pool = [e for e in edges if e in best]
print("edges", len(edges), "in main component", len(pool), flush=True)
times = [DEP_END * j / N for j in range(N)]; rng.shuffle(times)           # vehicle k departs at times[k]: nested subsets stay spread over 0-44 s
def new_route():
    cur = rng.choice(pool); route = [cur]; length = cur.getLength(); tries = 0
    while length < 3600 and tries < 40:
        tries += 1; dst = rng.choice(pool)
        if dst == cur: continue
        path, _ = net.getShortestPath(cur, dst)
        if not path or len(path) < 2: continue
        route += path[1:]; length += sum(e.getLength() for e in path[1:]); cur = path[-1]
    return [e.getID() for e in route]
routes = {k: new_route() for k in range(N)}
rou, fcd = D / "routes.rou.xml", D / "fcd.xml"
for attempt in range(8):
    with open(rou, "w") as f:
        f.write('<routes>\n<vType id="car" vClass="passenger" accel="2.6" decel="4.5" length="4.5" maxSpeed="33.3" sigma="0.5"/>\n')
        for k in sorted(range(N), key=lambda k: times[k]):
            f.write(f'<vehicle id="v{k}" type="car" depart="{times[k]:.2f}" departLane="best" departSpeed="max"><route edges="{" ".join(routes[k])}"/></vehicle>\n')
        f.write("</routes>\n")
    subprocess.run(["sumo", "-n", str(D / "manhattan.net.xml"), "-r", str(rou), "--fcd-output", str(fcd), "--begin", "0", "--end", str(SIM + 1),
                    "--step-length", "1", "--no-warnings", "--no-step-log", "--seed", "1", "--time-to-teleport", "-1"], check=True, cwd=D)
    pos = {k: [] for k in range(N)}
    for _, el in ET.iterparse(fcd, events=("end",)):
        if el.tag == "timestep":
            t = float(el.get("time"))
            for v in el.findall("vehicle"): pos[int(v.get("id")[1:])].append((t, float(v.get("x")), float(v.get("y"))))
            el.clear()
    bad = [k for k in range(N) if not pos[k] or pos[k][-1][0] < SIM - 1]
    print(f"attempt {attempt}: {len(bad)} vehicles leave the network before {SIM - 1} s", flush=True)
    if not bad: break
    for k in bad: routes[k] = new_route()
else:
    raise SystemExit("could not place every vehicle for the whole run")
lines = []; events = []
for k in range(N):
    p = pos[k]
    if not p: raise SystemExit(f"vehicle {k} never appeared")
    lines += [f"$node_({k}) set X_ {p[0][1]:.2f}", f"$node_({k}) set Y_ {p[0][2]:.2f}", f"$node_({k}) set Z_ 0"]
    for (t0, x0, y0), (t1, x1, y1) in zip(p, p[1:]):
        d = ((x1 - x0) ** 2 + (y1 - y0) ** 2) ** 0.5
        events.append((t0, f'$ns_ at {t0:.4f} "$node_({k}) setdest {x1:.2f} {y1:.2f} {d / max(t1 - t0, 1e-6):.4f}"'))
events.sort(key=lambda e: e[0])
OUT.write_text("\n".join(lines) + "\n" + "\n".join(e for _, e in events) + "\n")
dur = [len(pos[k]) for k in range(N)]
print("wrote", OUT, "events", len(events), "samples per vehicle min/median", min(dur), sorted(dur)[N // 2], flush=True)
