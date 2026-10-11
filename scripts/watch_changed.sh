#!/bin/bash
# Exits with one line on: a non-zero rc file, disk < 20 GB, both rerun_changed launchers finished, or every 100 completed jobs (by log "ALL DONE" / rc mtime).
R=~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing
t0=$(date -d "2026-10-11 04:00" +%s); new0=$(find $R -maxdepth 1 -name "rc_*.txt" -newermt "@$t0" | wc -l); last=$((new0/100))
while true; do
  bad=$(grep -L '^0$' $R/rc_ph_*.txt $R/rc_vg_*.txt 2>/dev/null | wc -l)
  new=$(find $R -maxdepth 1 -name 'rc_*.txt' -newermt "@$t0" | wc -l)
  free=$(df --output=avail -BG / | tail -1 | tr -dc 0-9); live=$(pgrep -fc "rerun_changed.py")
  if [ "$bad" -gt 0 ]; then echo "ALERT $bad non-zero rc: $(grep -L '^0$' $R/rc_ph_*.txt $R/rc_vg_*.txt | head -3 | xargs -n1 basename | tr '\n' ' ') (new done $new/688)"; exit 0; fi
  if [ "$free" -lt 20 ]; then echo "ALERT disk ${free}G"; exit 0; fi
  if [ "$live" -eq 0 ]; then echo "BOTH LAUNCHERS DONE: new rc files $new, bad=$bad"; exit 0; fi
  if [ $((new/100)) -gt $last ]; then last=$((new/100)); echo "progress $new/688 bad=$bad"; exit 0; fi
  sleep 60
done
