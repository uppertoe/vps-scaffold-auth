#!/usr/bin/env bash
# daemons.sh start|stop — on the server under test, the one-second sampler
# (sample.sh) and the codes server (benchload codes, fed the gateway's log),
# kept by PID files so that a restart of the gateway can restart them.
set -u
cd "$(dirname "$0")"
stop() {
  for f in /root/sampler.pid /root/codes.pid; do
    [ -f "$f" ] && kill -- -"$(cat "$f")" 2>/dev/null
    rm -f "$f"
  done
}
case $1 in
  stop) stop ;;
  start)
    stop
    setsid ./sample.sh >> /root/samples.txt 2>&1 < /dev/null & echo $! > /root/sampler.pid
    setsid sh -c 'docker compose logs -f --no-log-prefix --since 1s auth | ./benchload codes -listen :9099' >> /root/codes.log 2>&1 < /dev/null & echo $! > /root/codes.pid
    ;;
esac
