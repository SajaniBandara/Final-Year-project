#!/bin/bash
# Tracked watcher (run with run_in_background): exits with one line on a non-zero rc, disk < 20 GB, a launcher exiting early, both papers complete,
# or a new 100-job milestone for either paper.
R=~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing
pn=$(ls $R/rc_ph_*.txt | wc -l); vn=$(ls $R/rc_vg_*.txt | wc -l)
while true; do
  p=$(ls $R/rc_ph_*.txt | wc -l); v=$(ls $R/rc_vg_*.txt | wc -l)
  bad=$(grep -L '^0$' $R/rc_ph_*.txt $R/rc_vg_*.txt 2>/dev/null | wc -l)
  rf=$(pgrep -fc "rerun_failed.py"); free=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
  lp=$(pgrep -fc "rerun_phantom.py --run"); lv=$(pgrep -fc "rerun_vanguard.py --run")
  if [ "$rf" -eq 0 ] && [ "$bad" -gt 0 ]; then echo "ALERT: $bad non-zero rc (PHANTOM $p/486, VANGUARD $v/627): $(grep -L '^0$' $R/rc_ph_*.txt $R/rc_vg_*.txt | head -3 | xargs -n1 basename | tr '\n' ' ')"; exit 0; fi
  if [ "$free" -lt 20 ]; then echo "ALERT disk ${free}G"; exit 0; fi
  if [ "$lp" -eq 0 ] && [ "$p" -lt 486 ]; then echo "PHANTOM launcher exited at $p/486"; exit 0; fi
  if [ "$lv" -eq 0 ] && [ "$v" -lt 627 ]; then echo "VANGUARD launcher exited at $v/627"; exit 0; fi
  if [ "$p" -ge 486 ] && [ "$v" -ge 627 ]; then echo "BOTH COMPLETE p=$p v=$v bad=$bad"; exit 0; fi
  if [ $((p/100)) -gt $((pn/100)) ] || [ $((v/100)) -gt $((vn/100)) ] || [ "$p" -ge 486 -a "$pn" -lt 486 ]; then echo "progress PHANTOM $p/486 VANGUARD $v/627 bad=$bad"; exit 0; fi
  sleep 60
done
