#!/bin/bash
# PHANTOM then VANGUARD-HF at the gated tag (2026-10-12). Hydra stays (supervisor); NEXUS follows after the Manhattan calibration.
cd /home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project
python3 -u scripts/rerun_phantom.py --run --commit d8196c7 > logs/rerun/final_phantom.log 2>&1
python3 -u scripts/rerun_vanguard.py --run --commit d8196c7 --workers 12 > logs/rerun/final_vanguard.log 2>&1
