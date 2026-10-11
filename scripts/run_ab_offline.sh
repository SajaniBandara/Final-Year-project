#!/bin/bash
# AB2, AB3, AB5 offline grid on the head: 4 arms x 3 seeds + poison 6 rho x 2 aggregators x 3 seeds, 4 parallel (GPU is shared; each run ~35 s).
cd "$(dirname "$0")/../lstm_pipeline/src"; PY=/home/sdvn_hidden_attacks/.pyenv/versions/3.10.14/bin/python
mkdir -p ../ab_offline ../../logs/ab_offline
jobs_list=()
for s in 1 2 3; do
  for arm in fed central zero3 zero4; do jobs_list+=("--arm $arm --seed $s"); done
  for rho in 0.0 0.05 0.10 0.15 0.20 0.25; do for agg in brfa fedavg; do jobs_list+=("--arm poison --rho $rho --agg $agg --seed $s"); done; done
done
printf '%s\n' "${jobs_list[@]}" | xargs -P 4 -I{} sh -c "$PY ab_offline_head.py {} 2>&1 | tail -n 1" > ../../logs/ab_offline/run.log
echo ALL DONE >> ../../logs/ab_offline/run.log
