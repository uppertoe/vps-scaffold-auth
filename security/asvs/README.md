# OWASP ASVS 5.0.0 evidence register

This directory records, for every requirement of the OWASP Application
Security Verification Standard 5.0.0, what evidence the gateway has. It is a
working record for reviewers. It is not a certification, and it does not claim
that the gateway complies with the ASVS. The summary is in
[report.md](report.md).

## The source

`requirements-5.0.0.json` is the official machine-readable release, committed
verbatim:

- **Source:** <https://github.com/OWASP/ASVS/releases/download/v5.0.0_release/OWASP_Application_Security_Verification_Standard_5.0.0_en.json>,
  from the release at <https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release>.
- **sha256:** `bcdbec214d70abcfad9284a31d4f9e5134305831d628aad3aa85d7e26626cb35`.
- **Licence:** the ASVS is © the OWASP Foundation and its contributors, and is
  licensed under the Creative Commons Attribution-ShareAlike 4.0 International
  licence (CC BY-SA 4.0, <https://creativecommons.org/licenses/by-sa/4.0/>).
  The file keeps that licence; the rest of this repository is under its own
  MIT licence.

The file is read as data by `register.go`; nothing in it is executed. The test
`TestSourceIsTheOfficialRelease` fails if its sha256 changes.

## The register

`register.yaml` has one entry per requirement, in the standard's order, with
its ID, its level, a `status`, its `evidence` and a `note`.

The target is Level 2 in every chapter, and Level 3 in the chapters on
authentication (V6), session management (V7), authorisation (V8),
self-contained tokens (V9), cryptography (V11) and logging (V16). Every
requirement outside the target is listed as `not-applicable` with the note
"Outside target level.", so that every requirement is accounted for.

| Status | Meaning |
|---|---|
| `automated` | A test that runs in CI proves it. The evidence names the test functions. |
| `reviewed` | Someone read the code or the document. The evidence names the file and function, and the note says what was checked. |
| `excepted` | A deliberate, documented deviation. The note gives the reason. |
| `not-applicable` | The requirement does not apply. The note gives the reason. |
| `fail` | The gateway does not meet it. The note gives the reason and, where known, the smallest fix. |
| `unverified` | The evidence is outside this repository, or nobody has checked it yet. |

Each piece of evidence is one of `test NAME`, `code PATH [FUNCTION]`,
`row ID` (a row of [docs/security-assumptions.md](../../docs/security-assumptions.md),
held in [docs/assumptions](../../docs/assumptions)),
`mutation ID` (an entry of the security mutation catalogue,
[security/mutations/catalogue.d](../mutations/catalogue.d)) or `doc PATH`.
A mutation is cited only on an `automated` entry: it shows that the entry's
tests fail when the control is broken, which CI checks with `cmd/secmutate`. Where a row of the assumptions register is the evidence, its
own tests are the proof, and the entry names the ones that matter.

When the evidence is thin, the entry is `unverified` rather than a stretched
`reviewed`. A failing entry stays `fail` until a change in the code fixes it;
it is never relabelled `excepted` unless the owner documents the deviation.

## The checks

`go test ./...` runs `register_test.go`, which fails if:

- a requirement in the JSON is missing from the register, listed twice, or at
  the wrong level;
- a status is not one of the six above;
- an `automated` entry names no test, or names a test function that no file in
  the repository declares;
- a `reviewed` entry names no file, or names a file that does not exist or a
  function that file does not declare;
- any entry has no note, which covers every `excepted`, `not-applicable` and
  `fail`;
- a requirement outside the target is anything but "Outside target level.", or
  one inside it uses that note;
- a cited row or document does not exist;
- a cited mutation is not in the catalogue, or the catalogue lists it under
  another requirement;
- `report.md` differs from what the register gives.

`assurance_docs_test.go` holds the [assurance case](../assurance-case.md),
the [app identity contract](../app-identity-contract.md) and the
[defaults](../defaults.md) to the same sources. It fails if one of them cites
a row, a requirement, a test or a file that does not exist, or quotes a
requirement's status, as in "V6.3.3 (excepted)", that differs from the
register.

After changing the register, regenerate the summary with
`go test ./security/asvs -run TestReportIsCurrent -update`.

A pull request that changes a control cited here updates its entry in the same
pull request, as it does the assumptions register.
