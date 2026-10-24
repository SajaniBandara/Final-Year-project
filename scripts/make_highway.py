#!/usr/bin/env python3
"""make_highway.py -- highway scenario for the speed experiments (supervisor 2026-10-22). The urban traces cannot reach the high-speed regime the
papers' speed hypotheses need without implausible speeds, so speed is studied on a highway: 8 straight three-lane two-way highways, one under each
row of the simulator's fixed 8x8 RSU grid (y = 100 + 270 j, RSUs every 260 m along x = 100..1920), x = 0..2020 m, U-turn ramps at both ends so each
vehicle keeps looping its own highway for the whole run, no traffic lights. Each speed label is a separate SUMO run with that speed LIMIT on every
lane and a +/-10 % driver speed spread (speedFactor normc(1, 0.1)); nothing is time-scaled. 200 vehicles, 25 per highway, departures in 0..44 s.
Outputs ~/ns3_g13/mobility/mobility_highway_v<label>.tcl and docs/highway_speed_traces.csv."""
import csv, random, subprocess, xml.etree.ElementTree as ET
from pathlib import Path
REPO = Path(__file__).resolve().parent.parent; D = REPO / "sumo_sim" / "highway"; MOB = Path.home() / "ns3_g13/mobility"
N, ROWS, X0, X1, SEED, SIM, DEP_END = 200, 8, 0.0, 2020.0, 20261022, 181, 44.0
LABELS = [10, 40, 70, 100, 130, 150]
ys = [100.0 + 270.0 * j for j in range(ROWS)]
def build_net(label):
    v = label / 3.6
    nod = "".join(f'<node id="w{j}" x="{X0}" y="{y}"/><node id="e{j}" x="{X1}" y="{y}"/>' for j, y in enumerate(ys))
    edg = "".join(f'<edge id="E{j}" from="w{j}" to="e{j}" numLanes="3" speed="{v:.3f}"/><edge id="W{j}" from="e{j}" to="w{j}" numLanes="3" speed="{v:.3f}"/>' for j in range(ROWS))
    (D / "hw.nod.xml").write_text(f"<nodes>{nod}</nodes>"); (D / "hw.edg.xml").write_text(f"<edges>{edg}</edges>")
    subprocess.run(["netconvert", "-n", "hw.nod.xml", "-e", "hw.edg.xml", "-o", f"hw_v{label}.net.xml", "--no-warnings", "--offset.disable-normalization", "true"], check=True, cwd=D)
def run(label):
    build_net(label); rng = random.Random(SEED)
    times = sorted(DEP_END * k / N for k in range(N)); rng.shuffle(times)
    with open(D / f"hw_v{label}.rou.xml", "w") as f:
        f.write('<routes>\n<vType id="car" vClass="passenger" accel="2.6" decel="4.5" length="4.5" maxSpeed="60" speedFactor="normc(1,0.1,0.2,2)" sigma="0.5"/>\n')
        for k in sorted(range(N), key=lambda k: times[k]):
            j = k % ROWS; first = "E" if (k // ROWS) % 2 == 0 else "W"; second = "W" if first == "E" else "E"
            edges = " ".join(f"{first}{j} {second}{j}" for _ in range(60))
            f.write(f'<vehicle id="v{k}" type="car" depart="{times[k]:.2f}" departLane="random" departPos="random_free" departSpeed="desired"><route edges="{edges}"/></vehicle>\n')
        f.write("</routes>\n")
    fcd = D / f"fcd_v{label}.xml"
    subprocess.run(["sumo", "-n", f"hw_v{label}.net.xml", "-r", f"hw_v{label}.rou.xml", "--fcd-output", fcd.name, "--begin", "0", "--end", str(SIM + 2),
                    "--step-length", "1", "--no-warnings", "--no-step-log", "--seed", "1", "--time-to-teleport", "-1"], check=True, cwd=D)
    pos = {k: [] for k in range(N)}
    for _, el in ET.iterparse(fcd, events=("end",)):
        if el.tag == "timestep":
            t = float(el.get("time"))
            for v in el.findall("vehicle"): pos[int(v.get("id")[1:])].append((t, float(v.get("x")), float(v.get("y")), float(v.get("speed"))))
            el.clear()
    lines, events, spd, mov = [], [], [], {50: 0, 100: 0, 150: 0}
    for n in range(N):
        p = pos[n]
        if not p: raise SystemExit(f"vehicle {n} never inserted at label {label}")
        lines += [f"$node_({n}) set X_ {p[0][1]:.2f}", f"$node_({n}) set Y_ {p[0][2]:.2f}", "$node_({}) set Z_ 0".format(n)]
        for (t0, x0, y0, _), (t1, x1, y1, s1) in zip(p, p[1:]):
            dist = ((x1 - x0) ** 2 + (y1 - y0) ** 2) ** 0.5; v = dist / max(t1 - t0, 1e-6)
            events.append((t0, f'$ns_ at {t0:.4f} "$node_({n}) setdest {x1:.2f} {y1:.2f} {v:.4f}"')); spd.append(v)
        for t in mov:
            q = [x for x in p if x[0] == t]
            if q and q[0][3] > 0.1: mov[t] += 1
    events.sort(key=lambda e: e[0])
    (MOB / f"mobility_highway_v{label}.tcl").write_text("\n".join(lines) + "\n" + "\n".join(e for _, e in events) + "\n")
    mv = sorted(x for x in spd if x > 0.1); allm = sum(spd) / len(spd)
    return dict(trace=f"mobility_highway_v{label}.tcl", limit_kmh=label, mean_moving_kmh=round(3.6 * sum(mv) / len(mv), 1), mean_all_kmh=round(3.6 * allm, 1),
                p95_kmh=round(3.6 * mv[int(.95 * len(mv))], 1), max_kmh=round(3.6 * mv[-1], 1), residence_260m_s=round(260 / allm, 1),
                moving_pct_50_100_150="/".join(str(round(100 * mov[t] / N)) for t in (50, 100, 150)))
rows = []
for lb in LABELS:
    rows.append(run(lb)); print(rows[-1], flush=True)
with open(REPO / "docs" / "highway_speed_traces.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
