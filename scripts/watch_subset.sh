#!/bin/bash
# exits when the rerun_subset launcher is gone, or on disk < 20 GB, or a non-zero rc among the subset
R=~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing
while pgrep -f "rerun_subset.py" > /dev/null; do
  free=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
  [ "$free" -lt 20 ] && { echo "ALERT disk ${free}G"; exit 0; }
  bad=$(grep -L '^0$' $R/rc_vg_*.txt 2>/dev/null | wc -l)
  [ "$bad" -gt 0 ] && { echo "ALERT $bad non-zero rc: $(grep -L '^0$' $R/rc_vg_*.txt | head -3 | xargs -n1 basename | tr '\n' ' ')"; exit 0; }
  sleep 60
done
echo "SUBSET LAUNCHER DONE: vg rc files $(ls $R/rc_vg_*.txt | wc -l)/627 bad=$(grep -L '^0$' $R/rc_vg_*.txt | wc -l)"
