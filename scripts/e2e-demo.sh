#!/usr/bin/env bash
#
# e2e-demo.sh — the demonstration build's end-to-end stack (e2e/demo): the
# demonstration gateway image, the production Caddy with deploy/auth.caddy,
# and stand-ins for the Front desk and its capture listener. It proves that
# Caddy cannot reach the personas API, and walks a persona's sign-in from a
# handoff to the club app. See e2e/demo/demo_test.go.
#
# Needs Docker with Compose v2 and Go. Run from anywhere:  scripts/e2e-demo.sh

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PROJECT="${E2E_PROJECT:-vpsauth-e2e-demo}"
export E2E_PORT="${E2E_PORT:-18444}"
export E2E_COMPOSE="docker compose -p $PROJECT -f $ROOT/e2e/demo/compose.yml"
export E2E_CA="$ROOT/e2e/demo/.root.crt"
E2E_SESSION_SECRET="$(openssl rand -hex 32)"
E2E_DATA_KEY="$(openssl rand -hex 32)"
E2E_PERSONAS_TOKEN="$(openssl rand -hex 32)"
E2E_PERSONAS_TOKEN_HASH="$(printf '%s' "$E2E_PERSONAS_TOKEN" | openssl dgst -sha256 -r | cut -d' ' -f1)"
{ read -r E2E_SIGNING_KEY; read -r E2E_SIGNING_PUB; } < <(go run . -gen-signing-key)
export E2E_SESSION_SECRET E2E_DATA_KEY E2E_PERSONAS_TOKEN E2E_PERSONAS_TOKEN_HASH E2E_SIGNING_KEY E2E_SIGNING_PUB

cleanup() {
  status=$?
  if [ "$status" != 0 ]; then
    echo "--- gateway log ---" >&2
    $E2E_COMPOSE logs --no-color auth >&2 || true
  fi
  $E2E_COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f "$E2E_CA"
  exit "$status"
}
trap cleanup EXIT

$E2E_COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
$E2E_COMPOSE up -d --build --wait
ready=
for _ in $(seq 1 120); do
  if curl -sk -o /dev/null --resolve "auth.demo.test:$E2E_PORT:127.0.0.1" "https://auth.demo.test:$E2E_PORT/login"; then
    ready=1
    break
  fi
  sleep 1
done
[ -n "$ready" ] || { echo "e2e-demo: auth.demo.test did not answer within two minutes" >&2; exit 1; }
$E2E_COMPOSE cp caddy:/data/caddy/pki/authorities/local/root.crt "$E2E_CA"
go test -tags e2e -count=1 -v ./e2e/demo/
