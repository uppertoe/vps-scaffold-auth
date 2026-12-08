#!/usr/bin/env bash
# sample.sh — on the server under test, print one line a second: the time,
# the machine's CPU counters (/proc/stat: user nice system idle iowait irq
# softirq steal), the one-minute load average, each container's CPU time in
# microseconds and memory in bytes (its cgroup), and the gateway's VmRSS and
# VmHWM in KiB. scripts/bench-e2e.sh reads it for each step of the load.
set -u
cd "$(dirname "$0")"
declare -A cg
for s in caddy auth whoami; do
  id=$(docker compose ps -q "$s")
  cg[$s]=/sys/fs/cgroup/system.slice/docker-$id.scope
done
apid=$(docker inspect -f '{{.State.Pid}}' "$(docker compose ps -q auth)")
while :; do
  read -r _ u n s i w q sq st _ < /proc/stat
  read -r l1 _ < /proc/loadavg
  line="t=$(date +%s.%N | cut -c1-14) cpu=$u,$n,$s,$i,$w,$q,$sq,$st load=$l1"
  for c in caddy auth whoami; do
    us=$(awk '$1=="usage_usec"{print $2}' "${cg[$c]}/cpu.stat" 2>/dev/null)
    line+=" ${c}_us=${us:-0} ${c}_mem=$(cat "${cg[$c]}/memory.current" 2>/dev/null || echo 0)"
  done
  rss=$(awk '$1=="VmRSS:"{r=$2} $1=="VmHWM:"{h=$2} END{print r","h}' /proc/$apid/status 2>/dev/null)
  echo "$line auth_rss=${rss:-0,0}"
  sleep 1
done
