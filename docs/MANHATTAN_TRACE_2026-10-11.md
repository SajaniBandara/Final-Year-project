# Manhattan mobility trace for Hydra and NEXUS (2026-10-11)

Written for: the supervisor ("tell me when the Manhattan extract is ready").

**Status: ready.**

| Item | Value |
|---|---|
| Source | real OpenStreetMap data, Overpass API (kumi.systems mirror), 2026-10-11; no netgenerate, no synthetic grid |
| Area | Midtown Manhattan, bbox 40.7459, -73.9959 .. 40.7639, -73.9722 (lat, lon); ways clipped to the box |
| Network | SUMO 1.27 `netconvert`, osmNetconvert typemap, same TLS options as the Los Angeles extract; 2015 x 2006 m (LA trace: 1578 x 1874 m, RSU grid 8 x 8 at 250 m spacing fits both); 722 passenger edges, 552 in the main connected component |
| Vehicles | 400 in a fixed random order (seed 20261009), departures uniform over 0-44 s, ids 0..N-1 give the nested subsets N = 100..400 exactly as the LA `mobility_urban_N400_perm.tcl`; multi-leg random routes of at least 3.6 km, every vehicle stays in the network until 181 s (verified, 4 repair rounds) |
| Speed (all samples) | mean 25.6 km/h, p95 53.9 km/h, max 119 km/h; 78 % of samples moving, mean while moving 32.9 km/h |
| File | `~/ns3_g13/mobility/mobility_manhattan_N400_perm.tcl` (63,391 waypoint events); inputs and routes in `sumo_sim/manhattan/`; script `scripts/make_manhattan.py` |
| Smoke | full 181 s A1 p40 detection-only run on tag 49ada58, Gurobi loaded, rc 0 |

Two things to know before Hydra and NEXUS results are read:

1. **The frozen LSTM does not transfer.** On Manhattan the head (trained and calibrated on Los Angeles) fires 9,920 times in the A1 smoke run and the
   detection-only FPR is 0.168 (LA: 0.050). The directive says thresholds are set once on the default trace; for a new city the benign calibration has
   to be redone (benign runs on Manhattan, validation seeds). Decision needed: recalibrate the per-RSU thresholds on Manhattan benign data (and say so),
   or report the frozen detector as is and call it a generalisation result.
2. **Slow and fast variants** for Hydra's "low and high speed" arms are not generated yet (time-scaled copies, as for LA).

Not yet built, and needed before any Hydra or NEXUS run: the joint attack mode (see the verification document).
