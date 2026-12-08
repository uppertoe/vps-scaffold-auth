#!/usr/bin/env bash
#
# zap.sh — scan the e2e stack (e2e/compose.yml) with OWASP ZAP: the image
# built from this repository behind the production Caddy and the guard
# snippets from deploy/auth.caddy.
#
#   1. the ZAP baseline scan (passive) of the sign-in host and a guarded app
#      host, without a session;
#   2. the automation-framework plan in security/zap/af-plan.yaml, which
#      crawls and actively scans the admin pages as an administrator and the
#      staff app as a member of staff, with sessions made the way the e2e
#      test signs in (TestZAPSessions);
#   3. cmd/zapgate, which applies security/zap/rules.tsv to the reports and
#      fails on any High alert and on any Medium alert not triaged there.
#
# Needs Docker with Compose v2 and Go. Run from anywhere:  scripts/zap.sh
# The reports are written to ZAP_OUT (default: zap-report/ at the top of the
# repository). Leaves no containers behind.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# The image ZAP runs from, pinned by digest (the multi-arch index of the
# stable tag: ZAP 2.17.1, built 2026-11-29). The tag is for Renovate, which
# bumps the digest through the custom manager in renovate.json; Docker uses
# the digest.
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy:stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"

PROJECT="${ZAP_PROJECT:-vpsauth-zap}"
export E2E_PORT="${E2E_PORT:-18444}"
export E2E_ADDR="127.0.0.1:$E2E_PORT"
export E2E_COMPOSE="docker compose -p $PROJECT -f $ROOT/e2e/compose.yml -f $ROOT/security/zap/compose.yml"
OUT="${ZAP_OUT:-$ROOT/zap-report}"
WORK="$(mktemp -d)"
export E2E_CA="$WORK/root.crt"
SESSIONS="$WORK/sessions.env"

# Fresh keys for every run, as in scripts/e2e.sh; they never leave the stack.
E2E_SESSION_SECRET="$(openssl rand -hex 32)"
E2E_DATA_KEY="$(openssl rand -hex 32)"
E2E_TOTP_SETUP_CODE="$(openssl rand -hex 16)"
export E2E_SESSION_SECRET E2E_DATA_KEY E2E_TOTP_SETUP_CODE
{ read -r E2E_SIGNING_KEY; read -r E2E_SIGNING_PUB; } < <(go run . -gen-signing-key)
printf '# e2e signing key, made by scripts/zap.sh\n%s\n' "$E2E_SIGNING_PUB" > "$ROOT/e2e/.signing-keys.pub"
export E2E_SIGNING_KEY E2E_SIGNING_PUB
# The same for the ML-DSA-87 assertion, as in scripts/e2e.sh.
{ read -r E2E_SIGNING_KEY_ML_DSA_87; read -r E2E_SIGNING_PUB_ML_DSA_87; } < <(go run . -gen-signing-key-ml-dsa-87)
printf '# e2e ML-DSA-87 signing key, made by scripts/zap.sh\n%s\n' "$E2E_SIGNING_PUB_ML_DSA_87" > "$ROOT/e2e/.signing-keys-ml-dsa-87.pub"
export E2E_SIGNING_KEY_ML_DSA_87 E2E_SIGNING_PUB_ML_DSA_87
export E2E_NETWORK_RANGES=

cleanup() {
  status=$?
  if [ "$status" != 0 ]; then
    echo "--- gateway log (tail) ---" >&2
    $E2E_COMPOSE logs --no-color auth 2>/dev/null | tail -50 >&2 || true
  fi
  $E2E_COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$WORK" "$ROOT/e2e/.signing-keys.pub" "$ROOT/e2e/.signing-keys-ml-dsa-87.pub"
  exit "$status"
}
trap cleanup EXIT

$E2E_COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
$E2E_COMPOSE up -d --build --wait

ready=
for _ in $(seq 1 120); do
  if curl -skf -o /dev/null --resolve "auth.e2e.test:$E2E_PORT:127.0.0.1" "https://auth.e2e.test:$E2E_PORT/login"; then
    ready=1
    break
  fi
  sleep 1
done
[ -n "$ready" ] || { echo "zap: auth.e2e.test did not answer over TLS within two minutes" >&2; exit 1; }
$E2E_COMPOSE cp caddy:/data/caddy/pki/authorities/local/root.crt "$E2E_CA"

echo "zap: signing in the administrator and the member of staff"
E2E_ZAP_SESSIONS="$SESSIONS" go test -tags e2e -count=1 -run '^TestZAPSessions$' ./e2e/

# ZAP joins the stack's network and reaches each test host at Caddy's
# address on port 443, so the gateway's redirects, which name no port, work
# as they would in a browser.
caddy_ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PROJECT}_default\").IPAddress}}" "$($E2E_COMPOSE ps -q caddy)")"
hosts=()
for h in auth app; do hosts+=(--add-host "$h.e2e.test:$caddy_ip"); done

mkdir -p "$OUT"
rm -f "$OUT"/*.json "$OUT"/*.html
# ZAP runs as its own user (uid 1000), which must write the reports.
chmod 0777 "$OUT"
zap() {
  docker run --rm --network "${PROJECT}_default" "${hosts[@]}" -v "$OUT:/zap/wrk:rw" "$@"
}
# The admin forms carry their token in a field named csrf, which is not in
# ZAP's default list; adding it lets ZAP recognise the token and refresh it.
csrf_config=(-config 'anticsrf.tokens.token(15).name=csrf' -config 'anticsrf.tokens.token(15).enabled=true')

# The baseline scan exits 1 or 2 when it has alerts, which cmd/zapgate
# judges instead; 3 and above mean ZAP itself failed.
baseline() {
  local name="$1" target="$2" rc=0
  echo "zap: baseline scan of $target"
  zap "$ZAP_IMAGE" zap-baseline.py -t "$target" -m 2 -I -z "${csrf_config[*]}" \
    -J "baseline-$name.json" -r "baseline-$name.html" || rc=$?
  if [ "$rc" -ge 3 ]; then
    echo "zap: the baseline scan of $target failed to run ($rc)" >&2
    exit 1
  fi
}
baseline auth https://auth.e2e.test/login
baseline app https://app.e2e.test/

# ZAP does not expand environment variables in replacer rules, so the plan
# is copied with the sessions written in, to the temporary directory, which
# the cleanup removes.
echo "zap: authenticated scan (security/zap/af-plan.yaml)"
admin_cookie="$(sed -n 's/^ZAP_ADMIN_COOKIE=//p' "$SESSIONS")"
staff_cookie="$(sed -n 's/^ZAP_STAFF_COOKIE=//p' "$SESSIONS")"
plan="$(cat "$ROOT/security/zap/af-plan.yaml")"
plan="${plan//'${ZAP_ADMIN_COOKIE}'/$admin_cookie}"
plan="${plan//'${ZAP_STAFF_COOKIE}'/$staff_cookie}"
mkdir -m 0755 "$WORK/plan"
printf '%s\n' "$plan" > "$WORK/plan/af-plan.yaml"
chmod 0644 "$WORK/plan/af-plan.yaml"
docker run --rm --network "${PROJECT}_default" "${hosts[@]}" \
  -v "$OUT:/zap/wrk:rw" -v "$WORK/plan:/zap/plan:ro" \
  "$ZAP_IMAGE" zap.sh -cmd "${csrf_config[@]}" -autorun /zap/plan/af-plan.yaml

go run ./cmd/zapgate -rules security/zap/rules.tsv "$OUT"/baseline-auth.json "$OUT"/baseline-app.json "$OUT"/authenticated.json
