#!/bin/bash
# one line when: a non-zero rc, free disk < 12 GB, the launcher gone, or every 50 finished runs
cd /home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project; R=~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing
last=${1:-0}
while true; do
  d=0; b=0
  for f in $R/rc_*_smk_s*.txt; do [ -e "$f" ] || continue; if [ "$(cat "$f" 2>/dev/null)" = "0" ]; then d=$((d+1)); else b=$((b+1)); fi; done
  free=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
  if [ "$b" -gt 0 ]; then echo "ALERT $b non-zero rc (done $d of 300)"; exit 0; fi
  if [ "${free:-99}" -lt 12 ]; then echo "ALERT disk free ${free}G (done $d of 300)"; exit 0; fi
  if grep -q "SMOKE ALL DONE" logs/rerun/smoke_final.log; then echo "SMOKE ALL DONE: $d of 300, bad $b"; exit 0; fi
  if [ -z "$(pgrep -f run_smoke_final.py)" ]; then echo "launcher gone: done $d"; exit 0; fi
  if [ $((d/50)) -gt $((last/50)) ]; then echo "progress: $d of 300, load $(cut -d' ' -f1 /proc/loadavg), free ${free}G"; exit 0; fi
  sleep 60
done
