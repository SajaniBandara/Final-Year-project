#!/bin/bash
# Waits for the Manhattan calibration to finish, then restarts the PHANTOM -> VANGUARD-HF chain with 20 workers (resumable: finished jobs are skipped).
cd /home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project
until grep -q "ALL DONE" logs/calibration/manh_launcher.log; do sleep 30; done
pkill -f launch_final_chain.sh
pkill -f "rerun_phantom.py --run"
sleep 2
pkill -f "run_tag=ph_"
sleep 5
nohup bash -c 'python3 -u scripts/rerun_phantom.py --run --commit d8196c7 --workers 20 > logs/rerun/final_phantom2.log 2>&1; python3 -u scripts/rerun_vanguard.py --run --commit d8196c7 --workers 20 > logs/rerun/final_vanguard.log 2>&1' > /dev/null 2>&1 &
echo restarted
