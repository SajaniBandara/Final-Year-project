#!/usr/bin/env python3
"""make_n340_redraw.py -- redraw the 340-vehicle subset once (supervisor 2026-10-12, R1). The N-sweep traces are the first N vehicles of one permuted 400-vehicle
file, so N = 280, 340, 400 are nested. N = 340 is redrawn by the SAME rule with another fixed seed (20261014): vehicles 0..279 keep their ids (so N = 280 is
still nested in it), vehicles 280..399 are renumbered in a new random order, and the first 340 of the new file are the redrawn subset (60 of the 120 outside
the N = 280 set are replaced). Use the output with --N_Vehicles=340 only. Writes <name>_perm340.tcl next to each source trace."""
import random, re, sys
from pathlib import Path
MOB = Path("/home/sdvn_hidden_attacks/ns3_g13/mobility")
ID = re.compile(r'\$node_\((\d+)\)')
def main():
    rng = random.Random(20261014)
    order = list(range(280, 400)); rng.shuffle(order)
    mp = {i: i for i in range(280)}; mp.update({280 + k: order[k] for k in range(120)})
    for name in ("mobility_urban_N400_perm.tcl", "mobility_manhattan_N400_perm.tcl"):
        src = MOB / name
        if not src.exists(): print("missing", src); continue
        out = MOB / Path(name.replace("_perm.tcl", "_perm340.tcl"))
        txt = src.read_text()
        out.write_text(ID.sub(lambda m: "$node_(%d)" % mp.get(int(m.group(1)), int(m.group(1))), txt))
        kept = sum(1 for i in range(280, 340) if mp[i] == i)
        print("wrote", out, "| vehicles 280..339 unchanged:", kept, "of 60")
main()
