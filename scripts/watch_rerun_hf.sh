#!/bin/bash
# alert on: non-zero rc among the rerun jobs, launcher gone, disk < 20 GB, every 40 finished jobs
cd /home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project
last=${1:-0}
while true; do
  read d b < <(python3 - <<'PY'
import json,glob,os
R=os.path.expanduser('~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing/')
L=json.load(open('docs/vanguard_hf/vanguard_rerun_suspension_off_manifest.json'))
d=b=0
for j in L:
    try:
        fs=glob.glob(R+f"events_Attack*_{j['tag']}.csv"); rc=R+f"rc_{j['tag']}.txt"
        if fs and os.path.exists(rc) and open(fs[0]).readline().strip()=='# commit=11504cf':
            if open(rc).read().strip()=='0': d+=1
            else: b+=1
    except Exception: pass
print(d,b)
PY
)
  free=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
  if [ "${b:-0}" -gt 0 ]; then echo "ALERT $b non-zero rc (done $d)"; exit 0; fi
  if [ "${free:-99}" -lt 20 ]; then echo "ALERT disk ${free}G (done $d)"; exit 0; fi
  if grep -q "ALL DONE" logs/rerun/hf_suspension_off.log; then echo "ALL DONE: $d of 262, bad $b"; exit 0; fi
  if [ -z "$(pgrep -f '[r]erun_hf_suspension_off')" ]; then echo "launcher gone: done $d"; exit 0; fi
  if [ $((d/40)) -gt $((last/40)) ]; then echo "progress: $d of 262, load $(cut -d' ' -f1 /proc/loadavg), free ${free}G, mem $(awk '/MemAvailable/{printf "%.0f", $2/1e6}' /proc/meminfo)G"; exit 0; fi
  sleep 60
done
