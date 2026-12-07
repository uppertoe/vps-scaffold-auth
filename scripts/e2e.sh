#!/usr/bin/env bash
#
# e2e.sh — test the whole security chain: the production Caddy with the guard
# snippets from deploy/auth.caddy, the gateway image built from this
# repository, and an app that echoes what it receives. See e2e/chain_test.go.
#
# Needs Docker with Compose v2 and Go. Run from anywhere:  scripts/e2e.sh
# Leaves nothing behind; on failure it prints the gateway's and Caddy's logs.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# E2E_PROJECT names the compose project, so that two runs on one machine
# (two worktrees, say) keep apart; give each its own E2E_PORT too.
PROJECT="${E2E_PROJECT:-vpsauth-e2e}"
export E2E_PORT="${E2E_PORT:-18443}"
export E2E_ADDR="127.0.0.1:$E2E_PORT"
export E2E_COMPOSE="docker compose -p $PROJECT -f $ROOT/e2e/compose.yml"
export E2E_CA="$ROOT/e2e/.root.crt"
# Fresh keys for every run; they never leave the test stack.
E2E_SESSION_SECRET="$(openssl rand -hex 32)"
E2E_DATA_KEY="$(openssl rand -hex 32)"
E2E_TOTP_SETUP_CODE="$(openssl rand -hex 16)"
export E2E_SESSION_SECRET E2E_DATA_KEY E2E_TOTP_SETUP_CODE
# A fresh signing key from the gateway's own generator: the seed for
# AUTH_SIGNING_KEY, and its line for the published key set, which the gateway
# is given as AUTH_SIGNING_KEYS_FILE and the test verifies the assertions with.
{ read -r E2E_SIGNING_KEY; read -r E2E_SIGNING_PUB; } < <(go run . -gen-signing-key)
printf '# e2e signing key, made by scripts/e2e.sh\n%s\n' "$E2E_SIGNING_PUB" > "$ROOT/e2e/.signing-keys.pub"
export E2E_SIGNING_KEY E2E_SIGNING_PUB
# The same for the ML-DSA-87 assertion (Remote-Assertion-ML-DSA-87): a seed
# for AUTH_SIGNING_KEY_ML_DSA_87 and its line in the ML-DSA-87 key file.
{ read -r E2E_SIGNING_KEY_ML_DSA_87; read -r E2E_SIGNING_PUB_ML_DSA_87; } < <(go run . -gen-signing-key-ml-dsa-87)
printf '# e2e ML-DSA-87 signing key, made by scripts/e2e.sh\n%s\n' "$E2E_SIGNING_PUB_ML_DSA_87" > "$ROOT/e2e/.signing-keys-ml-dsa-87.pub"
export E2E_SIGNING_KEY_ML_DSA_87 E2E_SIGNING_PUB_ML_DSA_87

cleanup() {
  status=$?
  if [ "$status" != 0 ]; then
    echo "--- gateway log ---" >&2
    $E2E_COMPOSE logs --no-color auth >&2 || true
    echo "--- caddy log ---" >&2
    $E2E_COMPOSE logs --no-color caddy >&2 || true
  fi
  $E2E_COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f "$E2E_CA" "$ROOT/e2e/.auth-under-test.caddy" "$ROOT/e2e/.signing-keys.pub" "$ROOT/e2e/.tls-sessions" "$ROOT/e2e/.signing-keys-ml-dsa-87.pub"
  exit "$status"
}
trap cleanup EXIT

# A server repo tests its own copy of the guard snippets by setting
# E2E_AUTH_CADDY. The copy is tested as written, with two allowances for
# deployment differences that carry no security: a hard-coded auth host is
# renamed to the test domain, and a guard for a feature the server does not use
# is taken from the reference copy, with a notice. A missing security snippet
# fails the run.
OPTIONAL_SNIPPETS="auth_gate_static auth_gate_person uncacheable_gated role_gate role_gate_person role_redir"
REQUIRED_SNIPPETS="auth_gate_role role strip_client_identity strip_auth_cookie strip_public"
if [ -n "${E2E_AUTH_CADDY:-}" ]; then
  src="$E2E_AUTH_CADDY"
  export E2E_AUTH_CADDY="$ROOT/e2e/.auth-under-test.caddy"
  sed -E 's/^auth\.[A-Za-z0-9.-]+ \{/auth.{$DOMAIN} {/' "$src" > "$E2E_AUTH_CADDY"
  cmp -s "$src" "$E2E_AUTH_CADDY" || echo "e2e: renamed the copy's hard-coded auth host to auth.e2e.test"
  for s in $REQUIRED_SNIPPETS; do
    grep -q "^($s) {" "$E2E_AUTH_CADDY" || { echo "e2e: $src does not define ($s); copy it from deploy/auth.caddy" >&2; exit 1; }
  done
  for s in $OPTIONAL_SNIPPETS; do
    if ! grep -q "^($s) {" "$E2E_AUTH_CADDY"; then
      echo "e2e: $src does not define ($s); testing the reference version for that guard only"
      printf '\n' >> "$E2E_AUTH_CADDY"
      sed -n "/^($s) {/,/^}/p" deploy/auth.caddy >> "$E2E_AUTH_CADDY"
    fi
  done
fi

# The no-gateway cases test the guard catalogue that asks the gateway its
# site names (vars scaffold_gateway). A server's copy that still names
# auth:8080 directly passes every other case, and runs those as skipped, so
# that bumping gateway_ref before changing the catalogue line keeps CI green
# (UPGRADING's order).
catalogue="${E2E_AUTH_CADDY:-$ROOT/deploy/auth.caddy}"
if sed -n '/^(auth_gate_role) {/,/^}/p' "$catalogue" | grep -qF '{vars.scaffold_gateway}'; then
  export E2E_GATEWAY_VAR=1
else
  export E2E_GATEWAY_VAR=
  echo "e2e: the catalogue's auth_gate_role names its gateway directly; skipping the no-gateway cases"
fi

# The reference catalogue's auth host answers 404 for /verify and /healthz,
# which only the guards and the health check use, over the internal network.
# A server's copy without that block runs the case as skipped.
if sed -n '/^auth\.[^ ]* {/,/^}/p' "$catalogue" | grep -q '^[[:space:]]*@internal path /verify /healthz$'; then
  export E2E_INTERNAL_404=1
else
  export E2E_INTERNAL_404=
  echo "e2e: the catalogue's auth host does not answer 404 for /verify and /healthz; skipping that case"
fi

# The guards copy the gateway's Remote-Assertion to the app and delete a
# client's copy. The reference catalogue is always held to that. A server's
# copy that does not mention Remote-Assertion at all, because it predates the
# assertion, runs those cases as skipped until it takes the lines from
# deploy/auth.caddy; a copy that carries some of the lines is held to all.
if [ -z "${E2E_AUTH_CADDY:-}" ] || grep -q 'Remote-Assertion' "$catalogue"; then
  export E2E_ASSERTION=1
else
  export E2E_ASSERTION=
  echo "e2e: the catalogue's guards do not carry Remote-Assertion; skipping the assertion cases"
fi
# The same for the ML-DSA-87 assertion. A server's copy whose guards do not
# copy it yet is held only to deleting a client's copy, on every route.
if [ -z "${E2E_AUTH_CADDY:-}" ] || grep -qF 'header.Remote-Assertion-Ml-Dsa-87' "$catalogue"; then
  export E2E_ASSERTION_ML_DSA_87=1
else
  export E2E_ASSERTION_ML_DSA_87=
  echo "e2e: the catalogue's guards do not copy Remote-Assertion-ML-DSA-87; checking only that a client's copy is deleted"
fi

# Two passes, each on a fresh stack. The main pass runs TestChain with no
# network ranges. The network pass sets NETWORK_RANGES to every IPv4 address,
# so each test client is inside the network, and runs TestNetworkGates.
run_pass() {
  build="$1"
  $E2E_COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
  $E2E_COMPOSE up -d $build --wait

  # Caddy makes its local CA when it first issues a certificate; ask for one,
  # then copy the root out so the test can verify TLS rather than skip it.
  # Caddy issues each certificate on first use and, when a save collides, retries
  # a minute later (seen in a server's CI: "failed to rename ... .key"), so wait
  # until the auth host answers its sign-in page over TLS, for up to two minutes,
  # and stop with a clear message rather than run the tests against a host that
  # cannot yet shake hands.
  ready=
  for _ in $(seq 1 120); do
    if curl -skf -o /dev/null --resolve "auth.e2e.test:$E2E_PORT:127.0.0.1" "https://auth.e2e.test:$E2E_PORT/login"; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ -z "$ready" ]; then
    echo "e2e: auth.e2e.test did not answer over TLS within two minutes" >&2
    $E2E_COMPOSE logs caddy | tail -20 >&2
    exit 1
  fi
  $E2E_COMPOSE cp caddy:/data/caddy/pki/authorities/local/root.crt "$E2E_CA"

  echo "e2e: ${E2E_NETWORK_RANGES:+network }pass"
  go test -tags e2e -count=1 -v ./e2e/
}

export E2E_NETWORK_RANGES=
# The main pass signs two people in by emailed code and leaves their session
# tokens here for the TLS-cookie step.
export E2E_TLS_SESSIONS="$ROOT/e2e/.tls-sessions"
rm -f "$E2E_TLS_SESSIONS"
run_pass --build

# The TLS-cookie step, on the main pass's stack: the gateway is started again
# with Secure cookies, as in production, keeping its database, so the roles
# and sessions the main pass gave still hold. Secure cookies refuse the log
# mail backend, so the step names a mail relay that is never asked: it sends
# no code, and sends the main pass's session tokens under the old cookie name,
# as a browser signed in before the __Secure- prefix holds them. It proves
# that such a cookie keeps its session through the guards under test and is
# moved to the __Secure- name, which the guards copy and strip.
echo "e2e: TLS-cookie step"
E2E_COOKIE_INSECURE=false E2E_EMAIL_BACKEND=smtp E2E_SMTP_HOST=smtp.invalid \
  $E2E_COMPOSE up -d --wait auth
E2E_TLS_COOKIES=1 go test -tags e2e -count=1 -v -run '^TestSessionCookieNamesUnderTLS$' ./e2e/
export E2E_NETWORK_RANGES="org=0.0.0.0/1,128.0.0.0/1"
export E2E_TLS_SESSIONS=
run_pass ""
