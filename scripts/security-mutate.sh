#!/usr/bin/env bash
#
# security-mutate.sh — run the security mutation catalogue
# (security/mutations/catalogue.yaml). Each entry breaks one security control
# in a temporary copy of the module and runs the tests that must notice; the
# run fails if any mutation survives. The working tree is never changed.
#
# Run from anywhere. Arguments go to cmd/secmutate, for example:
#   scripts/security-mutate.sh -only SM01,SM02
#   scripts/security-mutate.sh -workers 2

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
exec go run ./cmd/secmutate "$@"
