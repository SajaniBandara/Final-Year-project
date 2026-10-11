#!/bin/bash
# Exits on: a new MILESTONE line in logs/pipeline.log, a non-zero rc file, disk < 20 GB, or the pipeline process dying before the last milestone.
cd "$(dirname "$0")/.."; R=~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing
seen=$(grep -c MILESTONE logs/pipeline.log 2>/dev/null); seen=${seen:-0}
while true; do
  now=$(grep -c MILESTONE logs/pipeline.log 2>/dev/null); now=${now:-0}
  if [ "$now" -gt "$seen" ]; then echo "$(grep MILESTONE logs/pipeline.log | tail -1)"; exit 0; fi
  bad=$(grep -L '^0$' $R/rc_*.txt 2>/dev/null | wc -l)
  if [ "$bad" -gt 0 ]; then echo "ALERT $bad non-zero rc: $(grep -L '^0$' $R/rc_*.txt | head -3 | xargs -n1 basename | tr '\n' ' ')"; exit 0; fi
  free=$(df --output=avail -BG / | tail -1 | tr -dc 0-9); [ "$free" -lt 20 ] && { echo "ALERT disk ${free}G"; exit 0; }
  if ! pgrep -f pipeline_after_rerun.sh > /dev/null && [ "$(grep -c 'corrections rerun done' logs/pipeline.log | head -1)" = 0 ]; then echo "ALERT pipeline process died: $(tail -2 logs/pipeline.log)"; exit 0; fi
  sleep 60
done
