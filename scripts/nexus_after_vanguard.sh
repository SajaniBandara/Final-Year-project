#!/bin/bash
cd /home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project
until [ -f logs/rerun/final_vanguard.log ] && grep -q "ALL DONE" logs/rerun/final_vanguard.log; do sleep 120; done
python3 -u scripts/rerun_nexus.py --run --commit d8196c7 --workers 20 > logs/rerun/final_nexus.log 2>&1
