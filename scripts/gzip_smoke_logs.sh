#!/bin/bash
# compress the stdout log of every finished smoke run (rc file present, log untouched for 3 min) until the smoke launcher is gone
cd /home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project; R=~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing
while pgrep -f "run_smoke_final.py" > /dev/null; do
  for f in logs/rerun/*_smk_s*.log; do
    [ -e "$f" ] || continue; t=$(basename "$f" .log)
    [ -f "$R/rc_$t.txt" ] && [ -z "$(find "$f" -mmin -3)" ] && nice -n19 gzip -f "$f"
  done
  sleep 300
done
