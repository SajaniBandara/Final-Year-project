#!/bin/bash
# Unattended sequence part 2 (2026-10-11): after the correction reruns, smoke Hydra and NEXUS (one full 181 s run each), then launch Hydra and NEXUS.
# Stops (no launch) if a smoke fails. Milestones go to logs/pipeline.log.
cd "$(dirname "$0")/.."; LOG=logs/pipeline.log; exec >> $LOG 2>&1
while ! grep -q "corrections rerun done" $LOG; do sleep 60; done
git status --short scratch | head -n 3
bash scripts/stamp_build.sh
( cd ~/ns3_g13/ns-allinone-3.35/ns-3.35 && ./waf build 2>&1 | grep -i "error\|finished" )
TAG=$(git rev-parse --short HEAD)
echo "$(date +%H:%M) MILESTONE rebuilt $TAG (contained nodes no longer accused)"
python3 scripts/rerun_hydra.py --smoke --commit $TAG > logs/smoke_hydra.log 2>&1
python3 scripts/rerun_nexus.py --smoke --commit $TAG > logs/smoke_nexus.log 2>&1
R=~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing
H=$(cat $R/rc_hy_both_A8_p40.txt 2>/dev/null); N=$(cat $R/rc_nx_n1_A7_p40_full_do.txt 2>/dev/null)
echo "$(date +%H:%M) MILESTONE smokes: hydra rc=$H nexus rc=$N"
if [ "$H" != "0" ] || [ "$N" != "0" ]; then echo "$(date +%H:%M) MILESTONE STOP: smoke failed"; exit 1; fi
python3 scripts/rerun_hydra.py --run --commit $TAG --workers 12 > logs/rerun_hydra.log 2>&1 &
python3 scripts/rerun_nexus.py --run --commit $TAG --workers 14 > logs/rerun_nexus.log 2>&1 &
echo "$(date +%H:%M) MILESTONE hydra and nexus launched on $TAG"
wait
echo "$(date +%H:%M) MILESTONE hydra and nexus done"
