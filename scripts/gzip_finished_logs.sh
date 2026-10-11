#!/bin/bash
# Compresses the stdout log of every FINISHED rerun job (rc file present, log untouched for 3 min). Sim stdout is ~60-130 MB per job
# (22 GB for 379 jobs on 2026-10-10); gzip gives about 10x. Loops until no rerun launcher is alive.
cd "$(dirname "$0")/.."; R=~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing
while pgrep -f "rerun_(phantom|vanguard|failed|changed|corrections|hydra|nexus).py" > /dev/null; do
  for f in logs/rerun/*.log; do
    [ -e "$f" ] || continue; t=$(basename "$f" .log)
    [ -f "$R/rc_$t.txt" ] && [ -z "$(find "$f" -mmin -3)" ] && nice -n19 gzip -f "$f"
  done
  sleep 600
done
