#!/usr/bin/env bash
#
# bench-container.sh — measure the gateway's image under the production limits
# in deploy/docker-compose.yml (128 MiB of memory, 128 processes, a read-only
# root, no capabilities, the nonroot user). It reports the image's size, the
# time to start, the idle memory, /verify's latency and memory under load,
# and the peak memory while an administrator's cards are rendered
# concurrently. docs/benchmarks.md records a run and how to read it.
#
# Needs Docker and Go. Run from anywhere:  scripts/bench-container.sh
# Leaves nothing behind but the image vps-auth-bench:local.
#
# Settings, all optional:
#   BENCH_CONCURRENCY  concurrent /verify requests (200)
#   BENCH_DURATION     how long the /verify load runs (30s)
#   BENCH_CARD_LEVELS  concurrent card renderings to try in turn ("1 4 16 32 64")
#   BENCH_CARD_DURATION how long each card level runs (15s)
#   BENCH_PROJECT      a prefix for the container, network and volume names

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CONC="${BENCH_CONCURRENCY:-200}"
DUR="${BENCH_DURATION:-30s}"
CARD_LEVELS="${BENCH_CARD_LEVELS:-1 4 16 32 64}"
CARD_DUR="${BENCH_CARD_DURATION:-15s}"
P="${BENCH_PROJECT:-vpsauth-bench}"
IMAGE=vps-auth-bench:local
AUTH="$P-auth"
VOL="$P-data"
WORK="$(mktemp -d)"

cleanup() {
  status=$?
  if [ "$status" != 0 ]; then
    echo "--- gateway log ---" >&2
    docker logs "$AUTH" >&2 2>&1 | tail -40 || true
  fi
  docker rm -f "$AUTH" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

say() { printf '%s\n' "$*" >&2; }
# value KEY FILE prints KEY's value from benchload's key=value output.
value() { sed -n "s/^$1=//p" "$2" | tail -1; }

say "Building the image..."
build_start=$(date +%s)
docker build -q -t "$IMAGE" . >/dev/null
say "  built in $(( $(date +%s) - build_start ))s"
image_bytes=$(docker image inspect -f '{{.Size}}' "$IMAGE")
arch=$(docker image inspect -f '{{.Architecture}}' "$IMAGE")

say "Building the load generator for linux/$arch..."
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -o "$WORK/benchload" ./cmd/benchload
chmod 0755 "$WORK" "$WORK/benchload"

# The gateway's settings: production limits and defaults, with mail going to
# the log (allowed only with COOKIE_INSECURE) and a network for the network
# reader. Fresh keys for every run.
cat > "$WORK/app-roles.tsv" <<'EOF'
bench	user	User	app.{$DOMAIN}
bench	editor	Editor	app.{$DOMAIN}
@label	bench	Bench app
@card-page	bench	/	Home
@path	bench	*	user
net	user	User	net.{$DOMAIN}
@label	net	Network app
@path	net	*	user
EOF
chmod 0644 "$WORK/app-roles.tsv"
DATA_KEY="$(openssl rand -hex 32)"
cat > "$WORK/env" <<EOF
DOMAIN=bench.test
AUTH_PUBLIC_URL=https://auth.bench.test
ADMIN_EMAILS=admin@example.org
SESSION_SECRET=$(openssl rand -hex 32)
DATA_ENCRYPTION_KEY=$DATA_KEY
TOTP_SETUP_CODE=$(openssl rand -hex 16)
EMAIL_BACKEND=log
COOKIE_INSECURE=true
TOTP_ENABLED=true
APP_ROLES_FILE=/etc/vps-auth/app-roles.tsv
NETWORK_RANGES=bench=10.0.0.0/8
EOF

docker volume create "$VOL" >/dev/null
# run_auth starts the gateway as deploy/docker-compose.yml runs it.
run_auth() {
  docker run -d --name "$AUTH" \
    --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true \
    --read-only --tmpfs /tmp:size=16m,noexec,nosuid,nodev \
    --memory 128m --memory-swap 128m --pids-limit 128 \
    --env-file "$WORK/env" \
    -v "$VOL:/data" -v "$WORK/app-roles.tsv:/etc/vps-auth/app-roles.tsv:ro" \
    "$IMAGE" >/dev/null
}
# load runs benchload beside the gateway: in its network namespace (so it
# reaches 127.0.0.1:8080, as Caddy reaches auth:8080) and its process
# namespace (so it reads the gateway's /proc/1/status). Its own memory is
# its own container's, not the gateway's.
load() {
  docker run --rm --network "container:$AUTH" --pid "container:$AUTH" --user 65532:65532 \
    -v "$WORK/benchload:/benchload:ro" --entrypoint /benchload "$IMAGE" "$@"
}
# offline runs benchload on the gateway's volume while the gateway is stopped.
offline() {
  docker run --rm --user 65532:65532 -v "$VOL:/data" -v "$WORK/benchload:/benchload:ro" \
    --entrypoint /benchload "$IMAGE" "$@"
}
# started measures the time from the container's start to its first 200
# from /healthz, which is all the image's healthcheck (/app -healthcheck)
# asks. Docker reports healthy at its next check after that, up to one
# interval later (15 s in deploy/docker-compose.yml). docker run cannot give
# the distroless image an exec-form healthcheck, so Docker's own status is
# not read here.
started() {
  load wait -since "$(docker inspect -f '{{.State.StartedAt}}' "$AUTH")"
}

say "First start, on an empty database..."
run_auth
started > "$WORK/start1"
docker stop -t 10 "$AUTH" >/dev/null && docker rm "$AUTH" >/dev/null

say "Seeding sessions, roles and a card..."
offline seed -db /data/auth.db -data-key "$DATA_KEY" > "$WORK/seed"
PERSON=$(value PERSON_TOKEN "$WORK/seed")
ADMIN=$(value ADMIN_TOKEN "$WORK/seed")
CARD=$(value CARD_ID "$WORK/seed")

say "Second start, on the seeded database..."
run_auth
started > "$WORK/start2"
say "Idle for 20s..."
sleep 20
load rss > "$WORK/idle"

say "/verify: $CONC concurrent requests for $DUR..."
load verify -c "$CONC" -d "$DUR" -person "$PERSON" > "$WORK/verify"
load rss > "$WORK/after-verify"
docker stats --no-stream --format '{{.MemUsage}}' "$AUTH" > "$WORK/stats-verify"

# A fresh process for the cards, so its peak (VmHWM) is the cards' own.
docker restart -t 10 "$AUTH" >/dev/null
load wait -since "$(docker inspect -f '{{.State.StartedAt}}' "$AUTH")" >/dev/null
: > "$WORK/cards"
# A level that kills the gateway (the kernel's OOM killer, at the container's
# limit) ends the card runs; the report says which level it was.
died=""
for c in $CARD_LEVELS; do
  for f in pdf qr.png; do
    say "Cards: $c concurrent $f for $CARD_DUR..."
    load cards -c "$c" -d "$CARD_DUR" -admin "$ADMIN" -card "$CARD" -file "$f" 2>/dev/null | sed "s/^/c${c}_${f}_/" >> "$WORK/cards" || true
    if [ "$(docker inspect -f '{{.State.Running}}' "$AUTH")" != true ]; then
      died="$c concurrent $f"
      break 2
    fi
  done
done
oom=$(docker inspect -f '{{.State.OOMKilled}}' "$AUTH")
exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$AUTH")
if [ -z "$died" ]; then
  load rss > "$WORK/after-cards"
else
  : > "$WORK/after-cards"
fi

mib() { awk -v b="$1" 'BEGIN { printf "%.1f", b / 1048576 }'; }
echo
echo "Image:   $(mib "$image_bytes") MiB ($arch)"
echo "Start:   empty database: first 200 from /healthz after $(value ready_ms "$WORK/start1") ms"
echo "         seeded database: first 200 after $(value ready_ms "$WORK/start2") ms"
echo "Idle:    RSS $(value rss_mib "$WORK/idle") MiB (peak so far $(value hwm_mib "$WORK/idle") MiB)"
echo "/verify: $CONC concurrent for $DUR, $(value errors "$WORK/verify") errors"
for k in person role network all; do
  printf '         %-8s %7s req/s  p50 %6s ms  p99 %6s ms  max %7s ms\n' "$k" \
    "$(value "${k}_rps" "$WORK/verify")" "$(value "${k}_p50_ms" "$WORK/verify")" \
    "$(value "${k}_p99_ms" "$WORK/verify")" "$(value "${k}_max_ms" "$WORK/verify")"
done
echo "         RSS peak $(value peak_rss_mib "$WORK/verify") MiB sampled, $(value hwm_mib "$WORK/verify") MiB VmHWM; after: RSS $(value rss_mib "$WORK/after-verify") MiB; cgroup $(cat "$WORK/stats-verify")"
echo "Cards:   (a fresh process; each level runs for $CARD_DUR)"
for c in $CARD_LEVELS; do
  for f in pdf qr.png; do
    k="c${c}_${f}_"
    printf '         %2s concurrent %-6s %6s/s  p50 %7s ms  p99 %7s ms  RSS peak %6s MiB  VmHWM %6s MiB  errors %s\n' "$c" "$f" \
      "$(value "${k}${f}_rps" "$WORK/cards")" "$(value "${k}${f}_p50_ms" "$WORK/cards")" "$(value "${k}${f}_p99_ms" "$WORK/cards")" \
      "$(value "${k}peak_rss_mib" "$WORK/cards")" "$(value "${k}hwm_mib" "$WORK/cards")" "$(value "${k}errors" "$WORK/cards")"
  done
done
if [ -z "$died" ]; then
  echo "         after: RSS $(value rss_mib "$WORK/after-cards") MiB, peak $(value hwm_mib "$WORK/after-cards") MiB of the 128 MiB limit; OOM-killed: $oom"
else
  echo "         the gateway stopped during $died: OOM-killed: $oom, exit code $exit_code"
fi
