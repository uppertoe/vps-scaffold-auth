# Security mutation catalogue

Each entry breaks one security control on purpose and names the tests that
must notice. `go run ./cmd/secmutate` (or `scripts/security-mutate.sh`)
applies each entry to a copy of the module, runs
`go test -run '^(TESTS)$' PACKAGE`, and fails if any mutation survives, that
is, if the tests still pass. `go test ./security/mutations` checks on every
run that each snippet still occurs exactly once and that each named test, row
and requirement exists.

Each entry is a file of its own, named by its ID, such as `SM07.yaml`. To add
an entry, find the highest number with `ls` and add a file under the next one.
The runner reads the entries in the order of their numbers. A file begins with
a comment naming the group of controls the entry belongs to, then holds the
entry as a one-item YAML list.

Keys, in this order:

```
id       SM and a number, never reused
control  what the control guarantees, one sentence
row      the assumption row it serves (docs/assumptions)
asvs     the ASVS 5.0.0 requirement it serves (security/asvs/register.yaml)
file     the non-test Go file to change
package  the package whose tests must fail
tags     optional: demo, to run the tests in the demonstration build
tests    the top-level tests in that package, one per line
find     the exact source to replace; it must occur once in the file
replace  the mutation
```

`find` and `replace` are literal blocks indented by four spaces; Go's tabs
follow the indentation.
