# App identity contract, version 1

This page is the exact interface an app behind the gateway relies on: the
headers the app receives, the signed assertion that repeats them, what the
proxy and the gateway guarantee, and what the app must check for itself. It
names no product as required. Any identity provider that satisfies this
contract, behind a proxy that does what Caddy does here, can replace the
gateway without a change to the apps.

This is version 1 of the contract, with version 2 described in
[its own section](#version-2-the-ml-dsa-87-assertion). A change that an app written to version 1
would misread (a header or claim removed or redefined, or a new check the app
must make) is a new version. Adding a claim is not, because an app ignores a
claim it does not know.

The contract describes what the gateway does today. Its evidence is in the
[security assumptions](../docs/security-assumptions.md) (rows C1 to C16) and
the [ASVS register](asvs/register.yaml). There has been no independent audit
of the contract or of its implementation.

## The parties

- **The proxy** (Caddy with the guard snippets in
  [`deploy/auth.caddy`](../deploy/auth.caddy)) faces every client. Before
  each request to a guarded route, it asks the identity provider whether the
  request is admitted, and copies the provider's answer to the app.
- **The identity provider** (the gateway) answers `GET /verify` for the app
  and role the guard names, from the request's session, network or card.
- **The app** receives the request only from the proxy, over a network that
  no client and no other app can reach (C9).

## The headers

On an admitted request to a guarded route, the app receives exactly these
headers from the proxy, and the proxy deletes any copy a client sent:

| Header | Value |
|---|---|
| `Remote-User` | The person's email address in lower case, `breakglass:<label>` for a break-glass card, or empty for a request admitted by its network |
| `Remote-Email` | The same value as `Remote-User` |
| `Remote-Roles` | The roles the reader holds in this app, comma-separated with no spaces (`user,admin`), and only roles the app's manifest declares |
| `Remote-Assertion` | The signed assertion described below, or empty when the provider does not sign |
| `Remote-Assertion-ML-DSA-87` | The same claims signed with ML-DSA-87 (version 2), or empty when the provider does not sign with ML-DSA-87. An app on version 1 ignores it |

These headers are never sent to an app, and the proxy deletes any copy a
client sends:

- `Remote-Groups`. The provider sends none, so an app never learns a
  person's lists or domain groups (C12).
- `Remote-Reader`. The provider sends it to the proxy, which does not copy it
  to the app. The kind of reader reaches the app only as the assertion's
  `reader` claim (C14).
- `Remote-Name`, `X-Reader`, `X-Auth-App`, `X-Auth-Role` and
  `X-Auth-Require` (C2, C4, C14).
- A client's `Remote-Assertion-ML-DSA-87`. The proxy deletes it on every
  route, guarded and public, and on a guarded route copies the provider's in
  its place (C2).
- Any header whose name holds an underscore or a dot, such as `Remote_User`
  or `Remote.User`, which CGI, WSGI and PHP servers read as `Remote-User`.
  From guard contract 2 the proxy deletes every such header on every route
  (C2).

`X-Reader` is a response header for the browser, not the app. The
`role_gate` and `role_gate_person` guards set it to `person`, `network` or
`card` so that a page can adapt to the kind of reader (C14).

A public route (`strip_public`) deletes every header in both lists, so an app
that reads `Remote-User` on a public route sees nothing a client wrote (C2).
The session cookie never reaches an app on any route (C3).

## The signed assertion

When the provider has a signing key, every admission carries one
`Remote-Assertion`: a JWS in compact serialisation, signed with Ed25519
(RFC 8032), whose claims repeat the headers of the same answer. A refusal
carries none (C16).

**The protected header** is fixed:

```json
{"alg":"EdDSA","typ":"JWT","kid":"<RFC 7638 thumbprint of the public key>"}
```

**The claims:**

| Claim | Value |
|---|---|
| `iss` | The provider's origin, such as `https://auth.example.org`, with no trailing slash |
| `aud` | The app's name, as the guard names it and the manifest declares it |
| `sub` | The same value as `Remote-User` and `Remote-Email`, empty for a network reader |
| `roles` | The same value as `Remote-Roles` |
| `reader` | `person`, `network` or `card` |
| `iat` | The time of signing, in seconds since the epoch |
| `exp` | `iat` plus 60 seconds |
| `jti` | 96 random bits in base64url |

One name is reserved and is not sent today: `uid`, for a stable user
identifier that survives a change of address. The provider does not hold one
yet, and `sub` remains the address.

One claim is optional, and is described under version 2: `team`, the
team a request is admitted within. The provider sends it only to an app
that opts into teams with a `@team` line in its snippet, together with the
deprecated `tenant`, which holds the same value.

An app ignores any claim it does not know, so a claim can be added without
breaking an app.

**Keys.** The key set is published as a text file, `signing-keys.pub`, with
one key on each line: the `kid`, a space, and the 32-byte public key in
base64url without padding. Blank lines and lines starting with `#` are
skipped. The `kid` must be the RFC 7638 thumbprint of the key as an OKP JWK,
so that anyone can recompute it from the key. The server repo commits the
file in the clear, the route renderer copies it into each app, and the
gateway refuses to start when the file is set and does not list its own key.
A key is rotated in three deploys: publish the new key beside the old, switch
the signing key, then remove the old key (README, "Signed identity for
apps").

The provider refuses, and an app must refuse, a published key that is of
small order under either sign, has a non-canonical encoding, or is not a
point on the curve (`ParseKeySet`, `TestParseKeySetRefusesWeakKeys`,
`TestParseKeySetRefusesPointsOffTheCurve`). Go's `ed25519.Verify` accepts a
forged signature under a small-order key
(`TestSmallOrderKeyAcceptsAForgery`).

## What the proxy and the provider guarantee

- Every client copy of the headers above is deleted before the provider's
  answer is copied, on guarded and public routes alike (C1, C2).
- The app and role a request is judged by are the guard's, never the
  client's, and a guard admits only on its own app's hosts (C4, C10).
- `Remote-Roles` holds only roles the app's manifest declares, and only the
  roles the reader holds in that app (G43, C10).
- The assertion and the headers are written in one place, `admit`, so they
  cannot differ (C16).
- The assertion's `aud` is the guard's app, so an assertion one app receives
  is refused by any other app that checks `aud`.
- When the provider does not sign, `Remote-Assertion` is sent empty, so the
  guard's copy is empty rather than absent.

The proxy's side of these guarantees is written down separately as the
**guard contract**, a number of its own that faces the operator, not the
apps. Each Caddy catalogue declares its guard contract on its first line
(`# guard-contract: 1`), and the gateway's `-check-config` compares it with
the oldest guard contract the gateway relies on (G92). The two numbers move
independently: a new guard contract adds lines to the catalogue and changes
nothing an app reads, and a new version of this contract need not change the
catalogue. Guard contract 1 is the catalogue that keeps the guarantees above
for version 1 of this contract.

## What an app must check

The apps' kit (v0.13 and later, `gateway/assertion.go`) is the reference
verifier. An app that verifies the assertion by other means must make the
same checks:

1. **The header.** Exactly one `Remote-Assertion`. An empty value, or the
   proxy's placeholder text for a missing header, counts as no assertion.
2. **The algorithm.** `alg` must be `EdDSA`, and a header with `crit` is
   refused. The algorithm is never taken from the token.
3. **The key.** `kid` is looked up in the published key set. A key of small
   order or with a non-canonical encoding is refused when the set is loaded.
4. **Audience and timing.** `aud` equals the app's own name exactly. `exp`,
   `iat` and an optional `nbf` are checked with 30 seconds of leeway, and
   `exp` minus `iat` is at most 5 minutes. An app may pin `iss` to the
   provider's origin, and should.
5. **Parsing.** The parse is strict. A duplicate key, trailing data, a JSON
   `null`, invalid UTF-8 and a token longer than 8 KiB are refused. A claim
   the app does not know is ignored.
6. **Binding.** `sub` equals `Remote-User` and `Remote-Email`, and `roles`
   equals `Remote-Roles`, byte for byte as UTF-8. A claim the assertion lacks
   requires its header to be empty. The kind of reader is taken from the
   `reader` claim, never from a header.
7. **Modes.** The verifier runs off, in warn mode or in enforce mode. In
   enforce mode a request without a valid assertion is refused with 401. In
   warn mode the failure is logged at most once a minute for each reason.
8. **Key reloads.** The key set is read again every 5 seconds, and 1 second
   after an unknown `kid`. A key file that does not parse keeps the previous
   keys and reports the app as not ready.
9. **Routes.** Public and webhook routes delete `Remote-Assertion` and
   `Remote-Reader` before the app's own code reads the request.

The kit does not keep `jti` to refuse a replay. An assertion is bound to its
app by `aud` and lasts 60 seconds, and it only repeats what the proxy already
delivered on the same request, so a replay within that time gives an app
nothing it did not have.

**Until an app enforces the assertion,** the assertion protects nothing, and
the app relies on the proxy alone: on the strips (C1, C2), on the app's
network being reachable only from the proxy (C9), and on the provider being
reachable only from the proxy. The [assurance case](assurance-case.md)
states this assumption for each claim that depends on it.

## Version 2: the ML-DSA-87 assertion

Version 2 adds a second assertion, signed with ML-DSA-87 (FIPS 204), so that
an app can move off Ed25519 before a quantum computer could forge it.
Version 1 is unchanged: `Remote-Assertion` is still sent, signed with
Ed25519, for as long as the provider has an Ed25519 key.

**The header.** `Remote-Assertion-ML-DSA-87` carries a JWS in compact
serialisation with the claims of version 1, exactly as `Remote-Assertion`
carries them, and this protected header:

```json
{"alg":"ML-DSA-87","typ":"JWT","kid":"<RFC 7638 thumbprint of the key as an AKP JWK>"}
```

The signature is pure ML-DSA-87 over the JWS signing input with an empty
context, as RFC 9964 defines it for JOSE, and is 4,627 bytes. The whole
header value is about 6.5 KB. Header names ignore case; Go and Caddy write
this one as `Remote-Assertion-Ml-Dsa-87`, and Caddy's response-header
placeholder matches that spelling alone.

**Keys.** The keys are published in their own file,
`signing-keys-ml-dsa-87.pub`, beside `signing-keys.pub`. Each line is the
`kid`, a space, and the 2,592-byte public key in base64url without padding,
about 3,500 characters. The `kid` is the base64url SHA-256 of
`{"alg":"ML-DSA-87","kty":"AKP","pub":"<key>"}` with no whitespace (RFC 9964
section 6). Blank lines and lines starting with `#` are skipped. A line whose
key is not exactly 2,592 bytes, or whose `kid` is not its key's thumbprint,
is refused, as is a `kid` listed twice. The provider refuses to sign with an
ML-DSA-87 key that the file does not list, and refuses the file without a
key.

**The app's policy.** An app names the one algorithm it accepts, with an
explicit setting such as `ASSERTION_ALG`:

- `EdDSA`, the default, is version 1: the app reads `Remote-Assertion` and
  `signing-keys.pub`, as above.
- `ML-DSA-87` is version 2: the app reads `Remote-Assertion-ML-DSA-87` and
  `signing-keys-ml-dsa-87.pub` alone, and pins `alg` to `ML-DSA-87`.

There is no setting that accepts either. An app on `ML-DSA-87` refuses a
request whose `Remote-Assertion-ML-DSA-87` is missing, empty, the proxy's
placeholder text or invalid, whatever `Remote-Assertion` holds, so stripping
the ML-DSA-87 header can never make the app fall back to Ed25519.

**The checks.** An app on version 2 makes the nine checks of version 1, with
these differences: the header is `Remote-Assertion-ML-DSA-87`; `alg` must be
`ML-DSA-87`; the key is looked up in `signing-keys-ml-dsa-87.pub`; and the
token may be up to 16 KiB. The binding of `sub` and `roles` to the headers is
unchanged.

**Reuse.** The provider may send one note for up to 45 seconds of its 60, to
every admission whose `aud`, `sub`, `roles`, `reader` and `team` are
byte-identical to its claims, because ML-DSA-87 signing is costly. A note is never sent with
less than 15 seconds left. Its `jti` therefore names the note, not the
request, and an app must not refuse a repeated `jti`. An app may in turn
remember the SHA-256 of each note it has verified until its `exp`, and skip
only the signature check for a note it has already verified; every other
check still runs on every request.

**The team.** Both assertions may carry `team`, the team the
request is admitted within, identically in each. It is a string matching
`^[a-z][a-z0-9_-]{0,63}$`; the provider refuses to sign any other value. When
there is no team the key is absent, never `""` or `null`. There is no
team header: the provider sends no `Remote-Team`, the guards copy none,
and the proxy deletes a client's copy on every route (C2, G94). The proxy
deletes a client's `Remote-Tenant` as well, the header's name before the
rename.

The claim was called `tenant` before the rename. For the transition, both
assertions also carry `tenant`, with the same value as `team`, and leave
both keys out together when there is no team. `tenant` is deprecated: an app
reads `team`, and may fall back to `tenant` only while the provider still
sends it. The provider stops sending `tenant` once Circuit reads `team`
(teams step 5). Since sending `team` beside `tenant` adds a claim and
changes none, this is still version 1 of the contract.

The standard build sends `team` only to an app whose snippet declares
`@team` (the manifest line `@team<TAB>app`), and only for a person's own
sign-in. A card, a network reader and the deploy check never carry one, and
an app without `@team` is never sent one. In a `@team` app every role is
held within one team: the `roles` of a note are the roles of the
team its `team` names, never another's, and nothing given to the whole
app (a domain group, a list, a network, guests, a card or an invitation)
gives a role there. A person may be a member of several teams of the
app; they choose one on the provider's choice page
(`https://<auth host>/team?app=<app>`, which an app may link to as its
"switch team" control), and the provider checks the choice against
their memberships at every request. A person who is a member of none is
refused before the app sees the request (G99). A demonstration build signs
the team of the visit its persona session belongs to (G94).

A `team`, when present, binds the request to that team, and a missing
`team` means no team. An app that scopes its data by team:

- reads `team` only from an assertion it has verified in enforce mode,
  never from a header and never in warn mode, and refuses to start without
  that mode;
- reads `team` on every request and never caches it, since the same
  session's next request may carry another team, or none;
- keys each account on (`team`, `sub`), never on `sub` alone, so that one
  address in two teams is two separate accounts;
- ends its own session, and starts a new one, whenever `team` differs from
  the one its session was started under, including when it appears or goes;
- refuses a request whose `team` does not match the rule above, and treats
  a request with no `team` as belonging to no team, never to a default
  one.

The provider's ML-DSA-87 note is reused only for an admission whose `team`
is also byte-identical (see Reuse).

**Moving an app.** The provider signs both assertions while any app is
moving. An app moves from `EdDSA` to `ML-DSA-87` in warn mode first, then in
enforce mode. The provider stops signing an algorithm only when no app's
policy names it, and an app moves back to `EdDSA` only while the provider
still signs Ed25519.

## How another provider satisfies this contract

An identity provider other than the gateway, such as any OpenID Connect
provider behind a forward-auth proxy, satisfies version 1 when all of these
hold:

- The proxy deletes every client copy of the headers listed above on every
  route, and copies the provider's values only on an admission.
- The provider decides each request for the app and role the guard names,
  and sends `Remote-User`, `Remote-Email` and `Remote-Roles` with the values
  defined above. An OIDC provider maps its own subject, verified email and
  group or role claims onto these values; `Remote-Roles` must hold only the
  roles the app declares.
- The provider signs an assertion with exactly the header and claims above,
  with Ed25519, `iss` its own origin and `aud` the app's name, lasting at
  most 5 minutes, and publishes its keys in the `signing-keys.pub` format
  with RFC 7638 thumbprints as `kid`.
- The provider and the app are reachable only from the proxy.

An OIDC ID token is not a substitute for the assertion. It is issued to the
provider's client (the proxy), not to each app, and its `aud` is that
client, so it does not bind an admission to one app. The provider must mint
the assertion per app as described here.

## Seeding a test or lab deployment

A lab can set up its groups, roles, administrators' authenticators and a
passkey without a person at a keyboard. The gateway's `-seed` flag writes the
groups, roles and authenticator secrets, and the software authenticator in
`passkey/softauthn`, with its command `cmd/softpasskey`, adds a passkey and
signs in with it over HTTP. The end-to-end suite
([`scripts/e2e.sh`](../scripts/e2e.sh), [`e2e/compose.yml`](../e2e/compose.yml),
[`e2e/chain_test.go`](../e2e/chain_test.go)) does the same through the
gateway's own pages, which the last part of this section describes.

**Settings.** Give the gateway fresh secrets for every run:

- `SESSION_SECRET` and `DATA_ENCRYPTION_KEY` from `openssl rand -hex 32`.
- `AUTH_SIGNING_KEY` and the line for `signing-keys.pub` from the gateway's
  `-gen-signing-key`, with `AUTH_SIGNING_KEYS_FILE` pointing at the file.
- `ADMIN_EMAILS` naming the lab's administrators and `TOTP_ENABLED=true`.
- `EMAIL_BACKEND=log` with `COOKIE_INSECURE=true`. The gateway then writes
  each email to its process log as JSON instead of sending it, and a sign-in
  code can be read from the record whose `to` is the address and whose
  `subject` is `<code> is your sign-in code`. The gateway refuses the log
  backend without the insecure-cookie mode, so a lab set up this way cannot
  be mistaken for production. A lab that sends real mail over TLS needs
  neither setting.
- `PASSKEYS_ENABLED=true` to add a passkey, and `APP_ROLES_FILE` pointing at
  the lab's manifest ([`e2e/app-roles.tsv`](../e2e/app-roles.tsv) is an
  example with ordinary roles, a card role and card pages).

**Seeding.** Stop the gateway, then run it once with `-seed` and the same
environment, with `SEED_ALLOW=lab` added:

```bash
docker compose stop auth
docker compose run --rm -e SEED_ALLOW=lab -v ./seed.json:/seed.json:ro auth -seed /seed.json
docker compose start auth
```

The seed refuses unless `SEED_ALLOW` is exactly `lab` (G80). Nothing else
reads that setting, and no example `.env` or `-init` profile writes it, so a
production server's environment never carries it. The seed also takes the
gateway's database lock, so it refuses while a gateway serves from the same
database.

The file is JSON with any of five sections:

```json
{
  "domain_groups": [
    {"label": "Lab staff", "domains": ["lab.example.org"]}
  ],
  "lists": [
    {"name": "editors", "label": "Editors", "members": ["amy@lab.example.org"]}
  ],
  "people": [
    {"email": "bob@lab.example.org", "lists": ["editors"],
     "roles": [{"app": "wiki", "role": "editor", "until": "2027-06-30"}]}
  ],
  "grants": [
    {"app": "wiki", "role": "user", "kind": "domain", "ref": "lab-staff"},
    {"app": "wiki", "role": "editor", "kind": "list", "ref": "editors"},
    {"app": "wiki", "role": "user", "kind": "guests"},
    {"app": "wiki", "role": "user", "kind": "network", "ref": "ward"},
    {"app": "wiki", "role": "user", "kind": "person", "ref": "carol@partner.example.net"}
  ],
  "admin_totp": [
    {"email": "admin@lab.example.org", "secret": "<FRESH BASE32 SECRET>"}
  ]
}
```

- A group's `name` is made from its `label`, as the New group page makes it,
  when the file gives none. A domain group needs at least one domain.
- A person in `people` is a shorthand: their `lists` add them to lists named
  in the file, and their `roles` are grants of kind `person`.
- A grant's `kind` is `person`, `list`, `domain`, `guests` or `network`. Its
  `ref` is the address, the group's name, or the network's name in
  `NETWORK_RANGES`, and is empty for guests. Only a person's grant takes
  `until`, the last day the role is held, in `DISPLAY_TIMEZONE`.
- `admin_totp` gives an administrator in `ADMIN_EMAILS` an authenticator
  secret in base32, sealed with `DATA_ENCRYPTION_KEY` as `-totp-enroll` seals
  it. Generate a fresh secret for every lab, for example with
  `head -c 20 /dev/urandom | base32`. The seed refuses a secret shorter than
  160 bits, the length `-totp-enroll` generates and RFC 4226 recommends, and
  an administrator named twice. Codes generated from the secret (RFC 6238, SHA-1, six digits, 30
  seconds) pass the admin step at `/totp`, so the lab needs no
  `TOTP_SETUP_CODE`.

Every entry passes the checks the admin pages make: the app and role must be
declared in the manifest and not kept for cards (G49), a network or guests
holds only `user` (G31), a domain group refuses a public email provider, and
a list that holds a role other than User takes only staff (G34). The seed
checks the whole file before it writes anything, and a fault there changes
nothing. A staff-only refusal is found as the change is made, so the seed
stops there and keeps what it made before; a corrected file can then be run
again. The seed adds what is missing and changes what differs, and never
removes anything the file does not name, so a second run changes nothing.
It logs each change without secrets, records each in the admin log under
`seed command`, and sends no email.

**A passkey.** `passkey/softauthn` is a software authenticator that any Go
module can import. `Authenticator` makes the registration and the sign-in a
phone or a computer would make, and `Form` gives each as the fields the
gateway's pages post. `Gateway` drives both ceremonies over HTTP as the
gateway's own script does. The command wraps it:

```bash
go run ./cmd/softpasskey register -origin https://auth.lab.example.org \
  -cookie '__Secure-vps_auth_session=…' -credential amy.json
go run ./cmd/softpasskey login -origin https://auth.lab.example.org \
  -credential amy.json -rd https://wiki.lab.example.org/
```

`-cookie` puts the session on the command line, where `ps` shows it and the
shell keeps it in its history, so use it on a lab machine only. An `http://`
origin is for a lab on the same machine only.

`register` needs the session cookie of a sign-in made in the last 15
minutes, from a browser or from a sign-in by code. An administrator whose
sign-in is older passes `/passkeys/confirm` first. `-computer` adds a
computer's passkey, as Windows Hello does, in place of a phone's. `login`
prints the cookies the gateway set, one `name=value` a line, the session
among them, and keeps a counting authenticator's counter in the file.
`register` creates the credential file before it adds the passkey, and
refuses a path that is already taken; `login` refuses a sign-in page whose
relying party differs from the one the credential was registered with. `-ca`
names a PEM file of root certificates for a lab with its own certificate
authority. The relying-party ID is the host of `AUTH_PUBLIC_URL`, and a
ceremony for any other host is refused. The credential file holds the
private key in the clear, so it belongs to the lab alone. A browser's own
virtual authenticator, such as the WebAuthn virtual authenticator in
Chrome's developer tools, works the same way through a real browser.

**Through the pages.** The end-to-end suite seeds through the gateway's own
pages instead.

- *Signing in by code.* Request a guarded page without a session, follow the
  redirect to `/login`, and post the page's hidden fields with `email` to
  `/request`. Read the code from the log, then post the code page's hidden
  fields with `code` to `/verify-code`.
- *The first administrator.* After signing in by code, `GET /admin/`
  redirects to the admin door, `/totp`. Post `code` set to `TOTP_SETUP_CODE`
  to `/totp/setup`. The door then shows the setup key in
  `<p class="setup-key">`. Generate a code from that key and post it to
  `/totp/setup/confirm`. The session then holds the admin tier.
- *Further administrators.* As an administrator holding the tier, post to
  `/admin/totp/code` for another address in `ADMIN_EMAILS`. The page shows a
  setup code in `<p class="totp-code">`, which that administrator uses at
  `/totp/setup` in place of `TOTP_SETUP_CODE`.
- *Roles.* Every admin post carries the `csrf` value from any admin page's
  hidden fields, with `Origin` set to the gateway's origin and
  `Sec-Fetch-Site: same-origin`. A domain group is `POST /admin/groups` with
  `from=new`, `kind=domain`, `label` and `domains` (separated by spaces). A
  list is the same post with `kind=list`, and a member is
  `POST /admin/groups/<list>/members` with `email`. A role is
  `POST /admin/apps/<app>/save` with `c` set to
  `give|<role>|<kind>|<holder>|0`, where `<kind>` is `domain_group`, `list`,
  `person`, `network` or `guests`, `<holder>` is the group, address or
  network (empty for guests), and the last field is an expiry in seconds
  since the epoch, or `0` for none.
- *A passkey.* The suite signs in by code with a phone's `User-Agent`, and
  the page that follows offers a passkey with `data-challenge` and
  `data-userid`. The suite answers it with the module's own test wrapper of
  `passkey/softauthn`, and posts the registration to `/passkeys/register`
  and a sign-in, made from the `data-challenge` of a fresh sign-in page, to
  `/passkey/login`.

**Cards.** An administrator creates a card with `POST /admin/break`. The
gateway shows a card's code only in its printed drawing, so the suite reads
it from a copy of the database, opened with the run's `DATA_ENCRYPTION_KEY`.
