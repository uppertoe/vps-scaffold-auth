#!/usr/bin/env bash
#
# bench-e2e.sh — the end-to-end capacity benchmark: TLS, Caddy with the
# production guard snippets and site preamble, the gateway and an app on one
# server under test, and the load from a second machine. docs/benchmarks.md,
# "End to end through Caddy", records a run and how it was made.
#
# Needs two fresh, disposable Ubuntu machines reachable as root over SSH
# (the platform's drill boxes were used), and Go and Python 3 here. It installs Docker
# on the server under test, builds the gateway's image there from this
# checkout, and leaves both machines as they are: delete them afterwards.
#
#   SUT_SSH_CONFIG=... SUT_HOST=... SUT_IP=... \
#   GEN_SSH_CONFIG=... GEN_HOST=... scripts/bench-e2e.sh OUTDIR [PHASE...]
#
# The phases, all by default, in this order:
#   setup    install Docker, build and start the stack, seed 10,000 sessions
#   a        guarded requests at 500, 2,000 and 10,000 sessions
#   fine     2,000 sessions at the rates between the ramp's steps
#   nolog    scenario A at 2,000 sessions with Caddy's access log off
#   gc       the collector's work at 500 and 10,000 sessions, then
#            scenario A at 10,000 without GOMEMLIMIT
#   tls      flat out with none, 2% and all requests on a new connection
#   mldsa    scenario A at 2,000 sessions with an ML-DSA-87 key as well
#   b        the realistic mix at 10,000 sessions
#   c        the cold start, three times
#   collect  stop the sampler and fetch its samples
# Each step's results are appended to OUTDIR/results.txt as key=value lines,
# and the server's one-second samples are fetched to OUTDIR/samples.txt;
# scripts/bench-e2e/summarise.py prints the table from the two.
#
# Settings, all optional:
#   BENCH_RATES     the open-loop rates to try in turn, per second
#   BENCH_FINE_RATES the rates of the fine phase ("450 500 550")
#   BENCH_STEP      how long each step is counted (20s), after 5s not counted
#   BENCH_SESSIONS  the session counts for scenario A ("500 2000 10000")

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"; shift
PHASES="${*:-setup a fine nolog gc tls mldsa b c collect}"
RATES="${BENCH_RATES:-200 400 600 700 800 900 1000 1200 1500}"
STEP="${BENCH_STEP:-20s}"
SESSIONS="${BENCH_SESSIONS:-500 2000 10000}"
: "${SUT_SSH_CONFIG:?}" "${SUT_HOST:?}" "${SUT_IP:?}" "${GEN_SSH_CONFIG:?}" "${GEN_HOST:?}"

S() { ssh -F "$SUT_SSH_CONFIG" -o BatchMode=yes "$SUT_HOST" "$@"; }
G() { ssh -F "$GEN_SSH_CONFIG" -o BatchMode=yes "$GEN_HOST" "$@"; }
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
value() { sed -n "s/^$1=//p" "$2" | tail -1; }
STACK=/work/scripts/bench-e2e
DC="cd $STACK && docker compose"

setup() {
  say "Building the load generator..."
  (cd "$ROOT" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$OUT/benchload" ./cmd/benchload)

  say "Fresh keys for the run..."
  { read -r SIGN; read -r SIGN_PUB; } < <(cd "$ROOT" && go run . -gen-signing-key)
  { read -r SIGN_ML; read -r SIGN_ML_PUB; } < <(cd "$ROOT" && go run . -gen-signing-key-ml-dsa-87)
  local stage; stage="$(mktemp -d)"
  rsync -a --exclude .git --exclude .claude "$ROOT/" "$stage/"
  printf '# bench-e2e signing key\n%s\n' "$SIGN_PUB" > "$stage/scripts/bench-e2e/.signing-keys.pub"
  printf '# bench-e2e ML-DSA-87 signing key\n%s\n' "$SIGN_ML_PUB" > "$stage/scripts/bench-e2e/.signing-keys-ml-dsa-87.pub"
  cat > "$stage/scripts/bench-e2e/.env" <<EOF
BENCH_TOTP_SETUP_CODE=$(openssl rand -hex 16)
BENCH_SESSION_SECRET=$(openssl rand -hex 32)
BENCH_DATA_KEY=$(openssl rand -hex 32)
BENCH_SIGNING_KEY=$SIGN
EOF
  printf 'BENCH_SIGNING_KEY_ML_DSA_87=%s\nBENCH_SIGNING_KEYS_FILE_ML_DSA_87=/etc/vps-auth/signing-keys-ml-dsa-87.pub\n' "$SIGN_ML" > "$stage/scripts/bench-e2e/.env.mldsa"
  # The production catalogue, with the site preamble in its auth site as the
  # route renderer puts it there.
  sed 's/^auth\.{\$DOMAIN} {$/&\n\timport preamble/' "$ROOT/deploy/auth.caddy" > "$stage/scripts/bench-e2e/.auth.caddy"
  grep -q 'import preamble' "$stage/scripts/bench-e2e/.auth.caddy"
  cp "$OUT/benchload" "$stage/scripts/bench-e2e/benchload"

  say "Installing Docker on the server under test..."
  S "export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null && apt-get -qq install -y docker.io docker-compose-v2 rsync >/dev/null"
  G "export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null && apt-get -qq install -y rsync >/dev/null" || true
  rsync -a --delete -e "ssh -F $SUT_SSH_CONFIG -o BatchMode=yes" "$stage/" "$SUT_HOST:/work/"
  rm -rf "$stage"

  say "Building and starting the stack..."
  S "$DC build -q auth && $DC up -d --wait"
  S "$DC exec -T caddy caddy version" > "$OUT/caddy-version.txt"
  S "$DC stop auth >/dev/null"
  say "Seeding 10,000 sessions..."
  S "v=\$(docker volume inspect -f '{{.Mountpoint}}' bench-e2e_auth_data) && $STACK/benchload seedmany -db \$v/auth.db -n 10000 -apps 5 > /root/tokens.txt && chown -R 65532:65532 \$v && wc -l < /root/tokens.txt"
  S "$DC up -d --wait"
  S "cat /root/tokens.txt" | G "cat > /root/tokens.txt"
  scp -F "$GEN_SSH_CONFIG" -q "$OUT/benchload" "$GEN_HOST:/root/benchload"
  # The generator checks the server's certificates against Caddy's internal CA.
  S "$DC exec -T caddy cat /data/caddy/pki/authorities/local/root.crt" | G "cat > /root/ca.pem"

  say "Starting the sampler and the codes server..."
  S "$STACK/daemons.sh start"
  S "nproc; free -m | sed -n 2p; uptime; uname -r; docker version -f '{{.Server.Version}}'" > "$OUT/sut.txt"
  G "nproc; free -m | sed -n 2p; uptime" > "$OUT/gen.txt"
}

# restart_auth applies an env file (.env, or .env plus .env.mldsa) and waits
# for the gateway to be healthy; the sampler and the codes server follow the
# new container.
restart_auth() {
  S "cd $STACK && cat .env $* > .env.run && docker compose --env-file .env.run up -d --wait auth >/dev/null && ./daemons.sh start"
  sleep 3
}

# step LABEL ARGS... runs one step of load and appends its results.
step() {
  local label=$1; shift
  say "  $label"
  G "/root/benchload e2e -ca /root/ca.pem -addr $SUT_IP:443 -tokens /root/tokens.txt -codes http://$SUT_IP:9099 -d $STEP -label ${label}_ $*" \
    | tee -a "$OUT/results.txt" > "$OUT/last.txt"
  echo "${label}_load=$(S 'cat /proc/loadavg' | cut -d' ' -f1)" >> "$OUT/results.txt"
}

# ramp PREFIX ARGS... steps through the rates until p99 passes 250 ms or
# more than 1% of requests fail, then sends flat out at two concurrencies.
# The first step first sends one request for each session, not counted, so
# that the sessions' first last-seen writes fall outside the counted load.
ramp() {
  local prefix=$1; shift
  local prime=-prime
  for r in $RATES; do
    step "${prefix}_r$r" -rate "$r" -c 2000 $prime "$@"
    prime=
    local p99 n bad
    p99=$(value "${prefix}_r${r}_all_p99_ms" "$OUT/last.txt")
    n=$(value "${prefix}_r${r}_all_count" "$OUT/last.txt")
    bad=$(( $(value "${prefix}_r${r}_errors" "$OUT/last.txt") + $(value "${prefix}_r${r}_refused" "$OUT/last.txt") ))
    if awk -v p="$p99" -v n="$n" -v b="$bad" 'BEGIN { exit !(p > 250 || b > 0.01 * (n + b)) }'; then
      break
    fi
  done
  for c in 32 128; do
    step "${prefix}_c$c" -c "$c" "$@"
  done
}

# ramp_rates PREFIX ARGS... is ramp's rate steps alone, at BENCH_RATES.
ramp_rates() {
  local prefix=$1 prime=-prime; shift
  for r in $BENCH_RATES; do
    step "${prefix}_r$r" -rate "$r" -c 2000 $prime "$@"
    prime=
  done
}

for phase in $PHASES; do
  case $phase in
    setup) setup ;;
    a)
      say "Scenario A: guarded requests"
      for n in $SESSIONS; do ramp "a_s$n" -sessions "$n" -mix guarded; done ;;
    tls)
      say "TLS: flat out with 0%, 2% and 100% of requests on a new connection"
      for nc in 0 0.02 1; do step "tls_nc$nc" -c 64 -sessions 2000 -new-conn "$nc"; done ;;
    mldsa)
      say "Scenario A with ML-DSA-87 as well, 2,000 sessions"
      restart_auth .env.mldsa
      ramp "mldsa_s2000" -sessions 2000 -mix guarded
      restart_auth ;;
    fine)
      say "Scenario A between the ramp's steps, 2,000 sessions"
      BENCH_RATES="${BENCH_FINE_RATES:-450 500 550}" ramp_rates "fine_s2000" -sessions 2000 -mix guarded ;;
    nolog)
      say "Scenario A with Caddy's access log off, 2,000 sessions"
      S "cd $STACK && sed -i 's/^\timport access_log$/\t# import access_log/' Caddyfile && docker compose restart caddy >/dev/null"
      sleep 3
      ramp "nolog_s2000" -sessions 2000 -mix guarded
      S "cd $STACK && sed -i 's/^\t# import access_log$/\timport access_log/' Caddyfile && docker compose restart caddy >/dev/null"
      sleep 3 ;;
    gc)
      say "The collector at 500 and 10,000 sessions, then without the memory ceiling"
      S "cd $STACK && echo BENCH_GODEBUG=gctrace=1 > .env.gctrace && echo BENCH_GOMEMLIMIT=off > .env.nolimit"
      restart_auth .env.gctrace
      for n in 500 10000; do
        S "cd $STACK && docker compose logs --no-log-prefix auth 2>&1 | grep -c '^gc '" > "$OUT/gc-before"
        step "gc_s${n}_r300" -rate 300 -c 2000 -prime -sessions "$n" -mix guarded
        echo "gc_s${n}_r300_collections=$(( $(S "cd $STACK && docker compose logs --no-log-prefix auth 2>&1 | grep -c '^gc '") - $(cat "$OUT/gc-before") ))" >> "$OUT/results.txt"
      done
      S "cd $STACK && docker compose logs --no-log-prefix auth 2>&1 | grep '^gc ' | tail -5" > "$OUT/gctrace-tail.txt"
      restart_auth .env.nolimit
      ramp "nolimit_s10000" -sessions 10000 -mix guarded
      restart_auth ;;
    b)
      say "Scenario B: the realistic mix"
      ramp "b_s10000" -sessions 10000 -mix real ;;
    c)
      say "Scenario C: the cold start, three times"
      tok=$(S "head -1 /root/tokens.txt")
      for i in 1 2 3; do
        S "cd $STACK && docker compose stop auth >/dev/null && t0=\$(date +%s%N) && docker compose start auth >/dev/null && \
           until [ \"\$(curl -sk -o /dev/null -w '%{http_code}' --resolve app1.bench.test:443:127.0.0.1 -b vps_auth_session=$tok https://app1.bench.test/)\" = 200 ]; do :; done; \
           echo c_run${i}_first_verify_ms=\$(( (\$(date +%s%N) - t0) / 1000000 ))" | tee -a "$OUT/results.txt"
        sleep 5
      done
      restart_auth ;;
    collect)
      S "$STACK/daemons.sh stop; cat /root/samples.txt" > "$OUT/samples.txt"
      S "cd $STACK && docker compose logs --no-log-prefix auth 2>&1 | grep -v 'email:log' | tail -50" > "$OUT/auth-log-tail.txt" || true ;;
    *) echo "unknown phase $phase" >&2; exit 2 ;;
  esac
done
say "Done: $OUT"
