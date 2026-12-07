# Other libraries' regression inputs

Each folder holds inputs taken, as data, from another WebAuthn relying-party
library's fix commits and test tables, for `upstream_inputs_test.go`. No code
from these projects is included or run. Each folder's `LICENSE` is that
project's licence (or, for the advisory, the GitHub Advisory Database's), and
each JSON file names its source file, test and the commit it was read at.

| Folder | Project | Licence | Read at |
|---|---|---|---|
| `go-webauthn/` | github.com/go-webauthn/webauthn | BSD-3-Clause | 115b6565703ed30f5bf54f14c6aa09f284a0634f |
| `py_webauthn/` | github.com/duo-labs/py_webauthn | BSD-3-Clause | c9ba2b7dad6b76bec89e44c76c8ed81fc43287bb |
| `fido2-net-lib/` | github.com/passwordless-lib/fido2-net-lib | MIT | c42427451437d19c2a98b39bf40265807176e575 |
| `simplewebauthn/` | github.com/MasterKale/SimpleWebAuthn | MIT | 01d1a640d5ded4fced0b45a9d806fd0ff44ad244 |
| `webauthn-framework/` | github.com/web-auth/webauthn-framework | MIT | da9bd13dfb1ad0d4260fdcebff07814b63b97a27 |
| `webauthn-rs-advisory/` | GHSA-22w3-693w-x895 (kanidm/webauthn-rs) | CC-BY-4.0 (advisory text) | the published advisory |

Each `ceremonies.json` holds responses recorded from real authenticators in
that project's tests (ES256 only), for `upstream_ceremonies_test.go` and
`upstream_devices_test.go`, with the project's licence, copyright line and
the commit read. A response that several projects carry is kept once, under
the first project it was found in.

Each library's expected verdict is its own policy. The expected verdict in
the test is this verifier's, stated with its reason where the two differ.

The FIDO Alliance's conformance test tool and its vectors are not public: the
Alliance provides them only under its Tool Request Agreement
(https://fidoalliance.org/certification/functional-certification/conformance/),
so none are included. Vectors some libraries embed from that tool are left
out for the same reason.
