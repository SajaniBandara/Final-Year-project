#!/bin/bash
# one-line event watcher for the final chain (2026-10-12): non-zero rc, disk < 20 GB, launcher death, calibration done, every 50 finished jobs
cd /home/sdvn_hidden_attacks/ns3_g13/g13_project_repo/Final-Year-project
R=~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing
cnt() { python3 - <<'PY'
import glob,os
R=os.path.expanduser('~/ns3_g13/ns-allinone-3.35/ns-3.35/results_routing/')
d=b=0
try:
    fl=glob.glob(R+'rc_ph_*.txt')+glob.glob(R+'rc_vg_*.txt')+glob.glob(R+'rc_nx_*.txt')
except Exception:
    fl=[]
for f in fl:
    if any(x in f for x in ('_g3_','_rb_','_bf_')): continue
    try:
        ev=glob.glob(R+'events_Attack*_'+os.path.basename(f)[3:-4]+'.csv')
        if ev and open(ev[0]).readline().strip()=='# commit=d8196c7':
            if open(f).read().strip()=='0': d+=1
            else: b+=1
    except Exception:
        pass
print(d,b)
PY
}
last=${1:-0}
while true; do
  read d b < <(cnt)
  free=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
  if [ "$b" -gt 0 ]; then echo "ALERT $b non-zero rc (done $d)"; exit 0; fi
  if [ "$free" -lt 20 ]; then echo "ALERT disk free ${free}G (done $d)"; exit 0; fi
  if [ "$(pgrep -fc 'rerun_phantom.py --run|rerun_vanguard.py --run|rerun_nexus.py --run|restart_chain_wide|launch_final_chain')" -eq 0 ]; then echo "launcher gone: done $d"; exit 0; fi
  if [ $((d/50)) -gt $((last/50)) ]; then echo "progress: $d done, load $(cut -d' ' -f1 /proc/loadavg), free ${free}G, workers $(pgrep -fc 'routing(.real)? --N_Veh')"; exit 0; fi
  sleep 60
done
