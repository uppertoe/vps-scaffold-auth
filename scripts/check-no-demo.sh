#!/usr/bin/env bash
#
# check-no-demo.sh — build the standard gateway unstripped and fail if its
# symbol table names any demonstration code: the internal/demo package or
# the capture transport. CI runs this in the test job; the image itself is
# built stripped, so the check is made on a binary built the same way but
# with its symbols kept.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
CGO_ENABLED=0 go build -trimpath -o "$out/auth" .
syms="$(go tool nm "$out/auth")"
if [ "$(printf '%s\n' "$syms" | wc -l)" -lt 1000 ]; then
	echo "check-no-demo: the symbol table looks empty; the check proves nothing" >&2
	exit 1
fi
if printf '%s\n' "$syms" | grep -E 'internal/demo|[Cc]apture(Sender|Transport)|demoMarker|DemoWorkspace|DemoPersona|DemoTombstone|server\.\(\*?Personas\)|NewPersonas|KindDemoWorkspace|demoPersonaSchema' | grep -vE 'store\.(hasDemoMarker|checkDemoMarker)' ; then
	echo "check-no-demo: the standard binary holds demonstration code (above)" >&2
	exit 1
fi
# The check must be able to fail: the demonstration build does hold it.
CGO_ENABLED=0 go build -trimpath -tags demo -o "$out/auth-demo" .
demosyms="$(go tool nm "$out/auth-demo")"
if ! printf '%s\n' "$demosyms" | grep 'internal/demo' >/dev/null; then
	echo "check-no-demo: the demonstration binary shows no internal/demo symbol, so the check cannot see one" >&2
	exit 1
fi
echo "check-no-demo: the standard binary holds no demonstration code"
