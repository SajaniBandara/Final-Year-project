#!/bin/bash
# Unattended sequence (2026-10-11): wait for the 49ada58 reruns, rebuild with the Hydra/NEXUS/eFADE switches, run the correction checks and the Manhattan
# head calibration, then launch the correction reruns. Writes logs/pipeline.log; the marker lines are the milestones.
cd "$(dirname "$0")/.."; LOG=logs/pipeline.log; exec >> $LOG 2>&1
echo "$(date +%H:%M) waiting for rerun_changed launchers"
while pgrep -f "rerun_changed.py" > /dev/null; do sleep 30; done
echo "$(date +%H:%M) MILESTONE launchers finished"
git status --short scratch | head -3
bash scripts/stamp_build.sh
( cd ~/ns3_g13/ns-allinone-3.35/ns-3.35 && ./waf build 2>&1 | grep -i "error\|finished" )
TAG=$(git rev-parse --short HEAD); strings ~/ns3_g13/ns-allinone-3.35/ns-3.35/build/scratch/routing/routing | grep -c "$TAG" | sed "s/^/binary carries tag $TAG: /"
echo "$(date +%H:%M) MILESTONE build $TAG"
python3 scripts/run_chk2.py > logs/chk2_run.log 2>&1 &
CH=$!
python3 scripts/calibrate_manhattan.py --run > logs/manh_cal.log 2>&1
echo "$(date +%H:%M) MILESTONE manhattan calibration: $(tail -1 logs/manh_cal.log)"
wait $CH
echo "$(date +%H:%M) MILESTONE checks done: $(tail -1 logs/chk2_run.log)"
python3 scripts/rerun_corrections.py vanguard $TAG 12 > logs/rerun_corr_vg.log 2>&1 &
python3 scripts/rerun_corrections.py phantom $TAG 8 > logs/rerun_corr_ph.log 2>&1 &
wait
echo "$(date +%H:%M) MILESTONE corrections rerun done"
